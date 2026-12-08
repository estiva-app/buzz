-- Prebuild idx_events_change_file (migrations/1010) on a populated database
-- without blocking writes: an invalid parent index ON ONLY `events`, each
-- partition's index built CONCURRENTLY and attached, then the parent is valid.
-- Run with psql in autocommit, from the repository root:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/maintenance/estiva_change_file_index.sql
-- Idempotent: an index already built or attached is skipped. See
-- docs/estiva-change-file-index.md.
SET lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS idx_events_change_file ON ONLY public.events (community_id,
    left(jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "a" && @.size() >= 2 && @[1] != "")[1]', '{}', true) #>> '{}', 256))
    WHERE kind = 1851 AND deleted_at IS NULL;

-- A cancelled concurrent build leaves an invalid, unattached index that
-- `IF NOT EXISTS` would then skip; drop it so it is built again.
SELECT format('DROP INDEX CONCURRENTLY IF EXISTS public.%I', c.relname)
FROM pg_index i
JOIN pg_class c ON c.oid = i.indexrelid
JOIN pg_inherits h ON h.inhrelid = i.indrelid AND h.inhparent = 'public.events'::regclass
WHERE c.relname LIKE '%\_change\_file\_idx'
  AND NOT i.indisvalid
  AND NOT EXISTS (SELECT 1 FROM pg_inherits ih WHERE ih.inhrelid = i.indexrelid)
ORDER BY c.relname
\gexec

-- One concurrent build per partition that has no attached index yet.
SELECT format(
    'CREATE INDEX CONCURRENTLY IF NOT EXISTS %I ON public.%I (community_id, '
    'left(jsonb_path_query_first(tags, %L, %L, true) #>> %L, 256)) '
    'WHERE kind = 1851 AND deleted_at IS NULL',
    p.relname || '_change_file_idx', p.relname,
    'strict $[*] ? (@[0] == "a" && @.size() >= 2 && @[1] != "")[1]', '{}', '{}')
FROM pg_inherits h
JOIN pg_class p ON p.oid = h.inhrelid
WHERE h.inhparent = 'public.events'::regclass
  AND NOT EXISTS (
    SELECT 1 FROM pg_inherits ih
    WHERE ih.inhparent = 'public.idx_events_change_file'::regclass
      AND ih.inhrelid IN (SELECT indexrelid FROM pg_index WHERE indrelid = p.oid))
ORDER BY p.relname
\gexec

-- Attach each one; the parent turns valid once every partition has one.
SELECT format('ALTER INDEX public.idx_events_change_file ATTACH PARTITION public.%I',
              p.relname || '_change_file_idx')
FROM pg_inherits h
JOIN pg_class p ON p.oid = h.inhrelid
WHERE h.inhparent = 'public.events'::regclass
  AND NOT EXISTS (
    SELECT 1 FROM pg_inherits ih
    WHERE ih.inhparent = 'public.idx_events_change_file'::regclass
      AND ih.inhrelid IN (SELECT indexrelid FROM pg_index WHERE indrelid = p.oid))
ORDER BY p.relname
\gexec

SELECT i.indisvalid, i.indisready, i.indislive, pg_get_indexdef(i.indexrelid) AS definition
FROM pg_index i
WHERE i.indexrelid = 'public.idx_events_change_file'::regclass;
