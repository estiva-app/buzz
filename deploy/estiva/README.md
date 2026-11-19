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
