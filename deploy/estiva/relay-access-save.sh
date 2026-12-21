#!/usr/bin/env bash
#
# Keep the relay's access log for 30 days, across deploys (SWW-2).
# Installed as /opt/estiva-relay-access/save.sh; run hourly by
# estiva-relay-access.timer, and by update.sh around each relay recreate.
#
# The relay writes one JSON line per access ("message":"access": auth, req,
# with its kinds, teams, counts and outcome) to its container's log. That log
# lives only as long as the container, and every deploy makes a new one: the
# deploy of buzz#106 on 21 Dec erased 17-21 Dec. This copies the access lines
# out, since the last run, into one gzip file per UTC day:
#
#   /var/log/estiva/relay-access/<YYYY-MM-DD>.jsonl.gz
#
# and deletes day files older than KEEP_DAYS. Read a day with `zcat`.
#
# Who read what and when is in these lines (pubkeys, team ids), so the folder
# is root-only. An erased person's lines age out with the files rather than
# being stripped at erasure (Miky, SWW-2 kickoff, 2026-12-21).
#
# Each run reads `docker logs --since <last run> --until <now>` of one
# container. When the container is new (a deploy), it reads that container's
# whole log. The old container's tail is saved by update.sh before it removes
# it; a recreate by hand outside update.sh loses what came after the last run,
# so run this first.

set -euo pipefail

CONTAINER="${CONTAINER:-buzz-prod-relay-1}"
OUT="${OUT:-/var/log/estiva/relay-access}"
STATE="${STATE:-/var/lib/estiva-relay-access}"
KEEP_DAYS="${KEEP_DAYS:-30}"

log() { echo "[$(date -Is)] $*"; }

umask 077
install -d -m 700 "$OUT" "$STATE"

# The timer and update.sh can start this at the same moment. Never wait long:
# update.sh may be holding the relay stopped while it waits for this.
exec 9>"$STATE/lock"
if ! flock -w 60 9; then
  log 'another save is still running; nothing saved'
  exit 1
fi

tmp="$(mktemp -d "$STATE/run.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

prune() {
  local cutoff f day
  cutoff="$(date -u -d "-${KEEP_DAYS} days" +%F)"
  for f in "$OUT"/*.jsonl.gz; do
    [[ -e "$f" ]] || continue
    day="$(basename "$f" .jsonl.gz)"
    # The day KEEP_DAYS ago goes too: its first lines are already that old.
    if [[ ! "$day" > "$cutoff" ]]; then
      rm -f -- "$f"
      log "deleted $day (older than $KEEP_DAYS days)"
    fi
  done
}

if ! id="$(docker inspect -f '{{.Id}}' "$CONTAINER" 2>/dev/null)"; then
  log "no container $CONTAINER; nothing saved"
  prune
  exit 0
fi

# State: "<container id> <time the last run read up to>".
last_id='' last_until=''
if [[ -s "$STATE/last" ]]; then
  read -r last_id last_until < "$STATE/last" || true
fi

now="$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)"
since_args=()
if [[ "$id" == "$last_id" && -n "$last_until" ]]; then
  since_args=(--since "$last_until")
  from="$last_until"
else
  from="the start of container ${id:0:12}"
fi

# By id, not name: if a recreate replaces the container mid-run, this fails
# and the state stays on the old one, instead of saving the new container's
# lines under the old id (and again on the next run).
docker logs "${since_args[@]}" --until "$now" "$id" > "$tmp/raw" 2>&1

# Route each access line to the day of its own timestamp, so a run across
# midnight splits correctly. A line without one goes to today.
today="$(date -u +%F)"
{ grep -F '"message":"access"' "$tmp/raw" || true; } | awk -v dir="$tmp" -v today="$today" '
  {
    day = today
    if (match($0, /"timestamp":"[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/))
      day = substr($0, RSTART + 13, 10)
    print > (dir "/" day ".jsonl")
    n++
  }
  END { print n + 0 > (dir "/count") }'

# Append as one more gzip member (zcat reads them as one stream), via a copy
# and a rename, so a run that dies midway never leaves a broken file.
for f in "$tmp"/*.jsonl; do
  [[ -e "$f" ]] || continue
  day="$(basename "$f" .jsonl)"
  dest="$OUT/$day.jsonl.gz"
  { [[ -e "$dest" ]] && cat -- "$dest"; gzip -c -- "$f"; } > "$tmp/$day.gz"
  mv -f -- "$tmp/$day.gz" "$dest"
done

# Written last: a run that dies before this repeats its window next time
# (a few duplicate lines) rather than skipping it.
echo "$id $now" > "$STATE/last.new"
mv -f "$STATE/last.new" "$STATE/last"

log "saved $(cat "$tmp/count") access lines from $from to $now"
prune
