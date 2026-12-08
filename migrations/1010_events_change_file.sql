-- Estiva: find a file's changes by the file they change (SPEC §6.13).
--
-- A list reads each file's current fields from `file_field_heads`, but until
-- the relay's startup backfill has checked that table (about ten minutes on
-- production, 8 Dec 2026), it folds the stored changes instead. That fold
-- found a list's changes with one jsonpath OR over every listed address, which
-- Postgres evaluates against every stored change: 20.7 s for 2,000 files on
-- production, and six at once ran past the statement timeout. This index keys
-- each live change by its file, its first `a` with a value (as
-- `fields::parse_change` reads it), so the fold reads only the listed files'
-- changes: 1.4 s for the same 2,000 files. It keeps the first 256 characters,
-- so a btree entry stays within its size limit whatever a change names (the
-- longest file on production was 107); the query compares the full value too.
--
-- The expression is built in, immutable and adds no function (AGENTS.md). A
-- query uses it only when it spells the same expression and states
-- `kind = 1851 AND deleted_at IS NULL` as literals (`fields::CHANGE_FILE`).
--
-- Brownfield operators MUST prebuild it concurrently, per partition, as
-- docs/estiva-change-file-index.md says. Startup is deliberately bounded: a
-- populated table fails the deployment rather than block ingestion while the
-- index builds. A prebuilt index skips the build and is checked below.
SET LOCAL lock_timeout = '1s';
SET LOCAL statement_timeout = '5s';
DO $$
BEGIN
    IF to_regclass('public.idx_events_change_file') IS NULL THEN
        CREATE INDEX idx_events_change_file ON public.events (community_id,
            left(jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "a" && @.size() >= 2 && @[1] != "")[1]', '{}', true) #>> '{}', 256))
            WHERE kind = 1851 AND deleted_at IS NULL;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_index i
        JOIN pg_class c ON c.oid = i.indexrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = 'idx_events_change_file'
          AND i.indisvalid AND i.indisready AND i.indislive
          AND pg_get_indexdef(i.indexrelid) =
              'CREATE INDEX idx_events_change_file ON ONLY public.events USING btree (community_id, "left"((jsonb_path_query_first(tags, ''strict $[*]?((@[0] == "a" && @.size() >= 2) && @[1] != "")[1]''::jsonpath, ''{}''::jsonb, true) #>> ''{}''::text[]), 256)) WHERE ((kind = 1851) AND (deleted_at IS NULL))'
    ) THEN
        RAISE EXCEPTION 'idx_events_change_file invalid or wrong definition; see docs/estiva-change-file-index.md';
    END IF;
END $$;
