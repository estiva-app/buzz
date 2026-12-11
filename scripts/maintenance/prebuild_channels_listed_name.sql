-- Prebuild upstream 0083's unique index on production before the merge deploys
-- (BUZ-2; migrations/REHEARSAL.md). From this moment the database refuses a
-- second listed open channel with the same name, so none can appear between the
-- duplicate count and the deploy; 0083 then only verifies the index.
--
-- Run outside a transaction, after the duplicate count reads 0 rows:
--   ssh root@<box> "docker exec -i buzz-prod-postgres-1 psql -U buzz -d buzz -v ON_ERROR_STOP=1" \
--     < scripts/maintenance/prebuild_channels_listed_name.sql
-- A failed concurrent build leaves an invalid index: DROP INDEX CONCURRENTLY it and run again.
--
-- Until the merge deploys, the running relay does not check names itself: a
-- create or rename onto a taken name fails with a database error instead of a
-- clean refusal. Run this on the day of the merge.

\echo == duplicates (the script stops here if any remain)
SELECT community_id, lower(name), count(*)
FROM public.channels
WHERE visibility = 'open' AND NOT unlisted
  AND channel_type IN ('stream', 'forum') AND deleted_at IS NULL
GROUP BY 1, 2 HAVING count(*) > 1;
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.channels
        WHERE visibility = 'open' AND NOT unlisted
          AND channel_type IN ('stream', 'forum') AND deleted_at IS NULL
        GROUP BY community_id, lower(name) HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'duplicate listed names remain (listed above): rename them first; no index was built';
    END IF;
END $$;

CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS idx_channels_listed_name
    ON public.channels (community_id, lower(name))
    WHERE visibility = 'open' AND NOT unlisted
      AND channel_type IN ('stream', 'forum') AND deleted_at IS NULL;

\echo == flags and definition (expect t|t|t and 0083's exact text)
SELECT i.indisvalid, i.indisready, i.indislive, pg_get_indexdef(i.indexrelid)
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE c.relname = 'idx_channels_listed_name';
