# Estiva fork migrations

`estiva-app/buzz` (`nfb-demo-kinds`) carries ten migrations of its own on top
of upstream `block/buzz`:

| Version | File | What it does |
| --- | --- | --- |
| 1001 | `1001_comment_fts.sql` | NIP-22 kind:1111 comments are searchable (buzz#18) |
| 1002 | `1002_object_title_fts.sql` | Objects are searchable by title, an issue also by ref (buzz#25) |
| 1003 | `1003_project_name_fts.sql` | A project is searchable by its root `name` as well as `title` |
| 1004 | `1004_company_folder.sql` | `channels.company`: the workspace's Company Folder, one per community (SPEC §3.4) |
| 1005 | `1005_file_search.sql` | `file_search`: the words of each project's current fields, for search (SPEC §6.13) |
| 1006 | `1006_relay_member_service.sql` | `relay_members.service`: a key let in only to do a job, on no team (SPEC §3.4) |
| 1007 | `1007_file_field_heads.sql` | `file_field_heads`: each file field's current change, so a list costs one row per field (SPEC §6.13) |
| 1008 | `1008_file_forms.sql` | `file_forms`: a converted file's first and current form (SPEC §6.15) |
| 1009 | `1009_private_team_front.sql` | `channels.front` / `channels.front_of`: a private team's two rooms (SPEC §3) |
| 1010 | `1010_events_change_file.sql` | `idx_events_change_file`: each change by its file, so a list folds only its files' changes; prebuild it per partition (`docs/estiva-change-file-index.md`) |

## Why 1001 and 1002

They were written as `0035` and `0036`, numbered on from upstream as it was on
27 Aug 2026. Upstream later used both numbers (`0035_relay_operators`,
`0036_relay_admin_actions`). sqlx tracks a migration by version and a sha384
of its SQL, so the same version with different SQL stops the relay at start
(`VersionMismatch`). Fork migrations now start at 1001, so they sort after
every upstream migration and upstream can keep numbering without colliding.

The files are **byte-identical** to the old `0035`/`0036`: only the version
changed, so their checksums (`8f589b33…`, `cb00d5be…`) still match what a
database that ran them recorded.

## Cutover on a database that already ran them as 35 and 36

With the relay stopped, before the first start of an image that carries this
rename:

```sql
UPDATE _sqlx_migrations SET version = 1001
 WHERE version = 35 AND encode(checksum, 'hex') LIKE '8f589b33%';
UPDATE _sqlx_migrations SET version = 1002
 WHERE version = 36 AND encode(checksum, 'hex') LIKE 'cb00d5be%';
```

Each must report `UPDATE 1`. The relay then runs upstream's 35..73 and skips
1001/1002 as applied. Upstream did not touch `search_tsv` after 0033, so running
upstream's later migrations after ours changes nothing ours set up.

## Undo is forward only

Once a version is recorded, an image without that file refuses to start
(`VersionMissing`), and the update timer keeps restarting it. Undo a fork
migration with a new forward migration (1003, …), never by reverting the file
or rolling the image back. Rolling back past this catch-up means restoring the
database dump taken before it.

## Next fork migration

Number it 1011. Never edit an applied one, even its comments: sqlx checksums the file,
and an image whose 1002 differs from the recorded one refuses to start. Keep `schema/tables/public/*.sql`,
`scripts/maintenance/nip_rs_search_allowlist.sql` (for search changes) and the
migration test in `crates/buzz-db/src/runtime/migration.rs` in step, as
`docs/database.md` asks.
