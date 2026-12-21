-- Prebuild idx_events_conversation_tags
-- (migrations/20261221114356_events_conversation_tags_index.sql) on a populated
-- database without blocking writes: an invalid parent index ON ONLY `events`,
-- each partition's index built CONCURRENTLY and attached, then the parent is
-- valid. Run with psql in autocommit, from the repository root:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f scripts/maintenance/estiva_conversation_tags_index.sql
-- Idempotent: an index already built or attached is skipped.
SET lock_timeout = '5s';

CREATE INDEX IF NOT EXISTS idx_events_conversation_tags ON ONLY public.events
    USING gin (tags jsonb_path_ops)
    WHERE kind IN (1111, 9) AND deleted_at IS NULL;

-- A cancelled concurrent build leaves an invalid, unattached index that
-- `IF NOT EXISTS` would then skip; drop it so it is built again.
SELECT format('DROP INDEX CONCURRENTLY IF EXISTS public.%I', c.relname)
FROM pg_index i
JOIN pg_class c ON c.oid = i.indexrelid
JOIN pg_inherits h ON h.inhrelid = i.indrelid AND h.inhparent = 'public.events'::regclass
WHERE c.relname LIKE '%\_conversation\_tags\_idx'
  AND NOT i.indisvalid
  AND NOT EXISTS (SELECT 1 FROM pg_inherits ih WHERE ih.inhrelid = i.indexrelid)
ORDER BY c.relname
\gexec

-- One concurrent build per partition that has no attached index yet.
SELECT format(
    'CREATE INDEX CONCURRENTLY IF NOT EXISTS %I ON public.%I USING gin (tags jsonb_path_ops) '
    'WHERE kind IN (1111, 9) AND deleted_at IS NULL',
    p.relname || '_conversation_tags_idx', p.relname)
FROM pg_inherits h
JOIN pg_class p ON p.oid = h.inhrelid
WHERE h.inhparent = 'public.events'::regclass
  AND NOT EXISTS (
    SELECT 1 FROM pg_inherits ih
    WHERE ih.inhparent = 'public.idx_events_conversation_tags'::regclass
      AND ih.inhrelid IN (SELECT indexrelid FROM pg_index WHERE indrelid = p.oid))
ORDER BY p.relname
\gexec

-- Attach each one; the parent turns valid once every partition has one.
SELECT format('ALTER INDEX public.idx_events_conversation_tags ATTACH PARTITION public.%I',
              p.relname || '_conversation_tags_idx')
FROM pg_inherits h
JOIN pg_class p ON p.oid = h.inhrelid
WHERE h.inhparent = 'public.events'::regclass
  AND NOT EXISTS (
    SELECT 1 FROM pg_inherits ih
    WHERE ih.inhparent = 'public.idx_events_conversation_tags'::regclass
      AND ih.inhrelid IN (SELECT indexrelid FROM pg_index WHERE indrelid = p.oid))
ORDER BY p.relname
\gexec

SELECT i.indisvalid, i.indisready, i.indislive, pg_get_indexdef(i.indexrelid) AS definition
FROM pg_index i
WHERE i.indexrelid = 'public.idx_events_conversation_tags'::regclass;
