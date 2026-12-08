# Change-file index deployment (Estiva, migration 1010)

Migration `1010_events_change_file.sql` adds the index a list's fold reads a
file's changes through:

```sql
CREATE INDEX idx_events_change_file ON events (community_id,
    left(jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "a" && @.size() >= 2 && @[1] != "")[1]', '{}', true) #>> '{}', 256))
    WHERE kind = 1851 AND deleted_at IS NULL;
```

It keeps a file's first 256 characters, so no change can name a file too long
for a btree entry; `fields::changes_to_files` compares the full value as well.

Like `0049` (`thread-window-deployment.md`), the migration bounds its lock
(1 s) and its statement (5 s): it builds the index on a fresh or small
database, and fails rather than hold a write-blocking lock while it builds on
a populated one. `events` is partitioned, so `CREATE INDEX CONCURRENTLY`
cannot run on it directly (`docs/database.md` §6).

## Brownfield procedure

Before starting a relay that carries migration 1010, against its database:

```bash
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/maintenance/estiva_change_file_index.sql
```

It creates the parent index `ON ONLY events` (invalid, no build), builds each
partition's index `CONCURRENTLY`, attaches it, and prints the parent's flags
and definition. Expect `t | t | t` and:

```text
CREATE INDEX idx_events_change_file ON ONLY public.events USING btree (community_id, "left"((jsonb_path_query_first(tags, 'strict $[*]?((@[0] == "a" && @.size() >= 2) && @[1] != "")[1]'::jsonpath, '{}'::jsonb, true) #>> '{}'::text[]), 256)) WHERE ((kind = 1851) AND (deleted_at IS NULL))
```

Then deploy normally: the migration finds the index, skips the build, checks
the flags and definition, and records itself. A partition created later gets
the index from its parent.

On the Estiva box: `docker exec -i buzz-prod-postgres-1 psql -U buzz -d buzz
-v ON_ERROR_STOP=1 < scripts/maintenance/estiva_change_file_index.sql`.

## Recovery

A cancelled concurrent build leaves an invalid partition index. Run the
script again: it drops each invalid, unattached `<partition>_change_file_idx`
concurrently before building. Never build it without `CONCURRENTLY` on a
populated table.
