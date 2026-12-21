# Estiva relay deploy

The Estiva relay runs on the box from `/opt/buzz` (`compose.yml`, project
`buzz-prod`), with the image named by `BUZZ_IMAGE` in `/opt/buzz/.env`
(`ghcr.io/estiva-app/buzz:nfb`). `relay-image.yml` publishes that tag on every
push to `nfb-demo-kinds`.

Until these units were installed, nothing on the box pulled it. A merged relay
change stayed on the old image until someone ran `docker compose pull relay`
by hand (CON-21 waited on exactly that, 2026-09-29). Peek, Ship, Estiva ID and
the docs each had a two-minute update timer; the relay now has the same.

## Install (once, from a checkout of `nfb-demo-kinds`)

```bash
scp deploy/estiva/update.sh root@<box>:/opt/buzz/update.sh
scp deploy/estiva/estiva-buzz-update.service deploy/estiva/estiva-buzz-update.timer root@<box>:/etc/systemd/system/
ssh root@<box> 'chmod 755 /opt/buzz/update.sh && systemctl daemon-reload && systemctl enable --now estiva-buzz-update.timer'
```

## Operate

- **Deploy now:** `systemctl start estiva-buzz-update`
- **What it did:** `journalctl -u estiva-buzz-update -n 50`. A run that finds
  no new image prints nothing.
- **Hold deploys** (e.g. during a manual migration):
  `systemctl stop estiva-buzz-update.timer`. `start` resumes.

## Which statement is slow (SWW-1)

Postgres loads `pg_stat_statements` (the `command:` of the `postgres` service
in `compose.yml`). `/opt/buzz/compose.yml` is a hand-installed copy, so a
change to that service is made in both places, then applied with
`docker compose up -d postgres` at a quiet hour: the relay answers "busy" for
a few seconds and its pools reconnect. Leave the box's file and the running
container in step: the next `update.sh` recreates the relay with compose, and
compose would recreate Postgres too if its definition had changed.

- **Slowest statements:** `docker exec buzz-prod-postgres-1 psql -U buzz -d buzz -c "SELECT calls, round(mean_exec_time) AS mean_ms, round(total_exec_time) AS total_ms, left(query, 200) FROM pg_stat_statements ORDER BY total_exec_time DESC LIMIT 20"`
- **Start a fresh window:** `SELECT pg_stat_statements_reset();` The stats
  survive clean restarts.

## Access log kept 30 days (SWW-2)

The relay's access lines (`"message":"access"`: each auth and read, with its
kinds, teams, counts and outcome) live in the container's log, which every
recreate erases. `relay-access-save.sh` copies them, since its last run, into
one gzip file per UTC day, `/var/log/estiva/relay-access/<YYYY-MM-DD>.jsonl.gz`,
and deletes days older than 30. `estiva-relay-access.timer` runs it hourly, and
`update.sh` runs it before and after it stops the old container, so a deploy
loses nothing. The folder is root-only: the lines hold who read what and when.
An erased person's lines age out with the files (decided at SWW-2's kickoff).

```bash
ssh root@<box> 'install -d -m 700 /opt/estiva-relay-access'
scp deploy/estiva/relay-access-save.sh root@<box>:/opt/estiva-relay-access/save.sh
scp deploy/estiva/estiva-relay-access.service deploy/estiva/estiva-relay-access.timer root@<box>:/etc/systemd/system/
scp deploy/estiva/update.sh root@<box>:/opt/buzz/update.sh
ssh root@<box> 'chmod 700 /opt/estiva-relay-access/save.sh && systemctl daemon-reload && systemctl enable --now estiva-relay-access.timer && systemctl start estiva-relay-access'
```

- **Read a day:** `zcat /var/log/estiva/relay-access/2026-12-21.jsonl.gz | jq -c 'select(.event == "req")'`
- **What it saved:** `journalctl -u estiva-relay-access -n 20 --output=cat`
- **Recreating the relay by hand** (not through `update.sh`): run
  `systemctl start estiva-relay-access` first, or the minutes since the last
  hourly run are lost.

## Error reports (PROD-7)

The relay sends its own faults (an `error!` line, a panic, `main` returning an
error) to Sentry project `relay`, built from a fixed list of fields
(`crates/buzz-relay/src/error_reports.rs`). Two lines in `/opt/buzz/.env`, read
on the next recreate:

- `SENTRY_DSN=` the `relay` project's DSN. Unset, nothing is reported.
- `BUZZ_ERROR_TEST_PUBKEYS=` the hex keys (comma-separated) that may call
  `POST /_estiva/error-on-purpose/{error|flood|panic}`, NIP-98 signed. Unset,
  that route answers 404.

The script refuses to deploy unless `BUZZ_AUTO_MIGRATE=true`, because the relay
migrates on start and a new image must never come up against an old schema. It
exits non-zero, with the relay's last 50 log lines, if the new container is not
healthy on the pulled image within three minutes.
