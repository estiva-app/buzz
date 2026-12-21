#!/usr/bin/env bash
#
# Pull-based relay deploy for the Estiva box. Runs from estiva-buzz-update.timer;
# nothing connects in (PEEK-54). Installed as /opt/buzz/update.sh.
#
# Same shape as Peek's and Estiva ID's update.sh, and for the same reasons:
#
#   * compare image IDs, because `docker compose pull` is silent about whether
#     anything changed;
#   * `--force-recreate`, because compose compares the *service definition* and
#     a new image behind an unchanged `:nfb` tag does not change it;
#   * verify the running container is the image just pulled, because "healthy"
#     and "updated" are different claims and only one of them is being tested.
#
# Relay specifics:
#
#   * The image is whatever BUZZ_IMAGE in /opt/buzz/.env names — the same value
#     compose.yml starts the relay with — so the two cannot drift apart.
#   * Migrations run in the relay on start (BUZZ_AUTO_MIGRATE=true in .env), so
#     there is no migrate step here. Without it, a new image carrying a migration
#     would start against the old schema; refuse to deploy rather than do that.
#   * A restart drops every open socket for a few seconds; clients reconnect.
#     That is the same cost as the manual `docker compose up -d relay` this
#     replaces.

set -euo pipefail

DEPLOY_DIR="${DEPLOY_DIR:-/opt/buzz}"
SERVICE="${SERVICE:-relay}"

cd "$DEPLOY_DIR"

log() { echo "[$(date -Is)] $*"; }

env_value() { sed -n "s/^$1=//p" .env | tail -n1; }

IMAGE="${IMAGE:-$(env_value BUZZ_IMAGE)}"
[[ -n "$IMAGE" ]] || { log 'FAILED: BUZZ_IMAGE is not set in .env'; exit 1; }

if [[ "$(env_value BUZZ_AUTO_MIGRATE)" != "true" ]]; then
  log 'FAILED: BUZZ_AUTO_MIGRATE is not true in .env; a new image could start on an unmigrated schema'
  exit 1
fi

current_digest() {
  local id
  id="$(docker image inspect --format '{{.Id}}' "$IMAGE" 2>/dev/null | tail -n1)"
  [[ -n "$id" ]] && echo "$id" || echo 'none'
}

before="$(current_digest)"
docker compose pull --quiet "$SERVICE"
after="$(current_digest)"

if [[ "$before" == "$after" ]]; then
  exit 0
fi

log "new image: ${before:0:19} -> ${after:0:19}"

# Recreating the container erases its log, so save its access lines first
# (SWW-2): once while it still serves, then the last seconds after it stops.
# A failed save warns and the deploy goes ahead.
ACCESS_SAVE="${ACCESS_SAVE:-/opt/estiva-relay-access/save.sh}"
save_access() {
  [[ -x "$ACCESS_SAVE" ]] || return 0
  timeout 300 "$ACCESS_SAVE" || log 'WARNING: saving the relay access log failed; deploying anyway'
}

save_access
log 'restarting service'
docker compose stop "$SERVICE"
save_access
docker compose up -d --force-recreate "$SERVICE"

container_health() {
  local id
  id="$(docker compose ps -q "$SERVICE" 2>/dev/null || true)"
  [[ -n "$id" ]] || { echo 'missing'; return; }
  docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$id" 2>/dev/null || echo 'missing'
}

# The healthcheck runs every 10 s and migrations run before the relay listens,
# so allow three minutes rather than Peek's one.
for _ in {1..90}; do
  case "$(container_health)" in
    healthy)
      running="$(docker inspect -f '{{.Image}}' "$(docker compose ps -q "$SERVICE")" 2>/dev/null || echo unknown)"
      if [[ "$running" != "$after" ]]; then
        log "FAILED: still running ${running:0:19}, expected ${after:0:19}"
        exit 1
      fi
      log "healthy on ${running:0:19}"
      docker image prune -f --filter 'until=168h' >/dev/null 2>&1 || true
      exit 0
      ;;
    unhealthy) break ;;
  esac
  sleep 2
done

log 'FAILED: relay did not become healthy after deploy'
docker compose logs --tail 50 "$SERVICE"
exit 1
