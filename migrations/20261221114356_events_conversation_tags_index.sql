-- Estiva: a tags index over comments and chat messages only (kinds 1111 and
-- 9), so a conversation read by tag never rechecks other kinds' tags.
--
-- A topic list's activity asks for the comments and messages on up to 100
-- files at once, with one `#A` or `#O` jsonpath over their addresses. The
-- full `idx_events_tags_gin` matches every event naming those addresses, and
-- on production most of them are kind:1851 changes, whose tags carry field
-- values (9.5 KB on average, up to 194 KB). Postgres rechecks each of them
-- against the jsonpath before dropping it for its kind: 2,050 candidates for
-- 47 comments, 250–460 ms per statement on 21 Dec 2026, so twelve such
-- filters held Peek's file page for 1.3–1.6 s. Over this index the same
-- statements read 360 candidates in 2–30 ms on a copy of production.
--
-- A read uses it when its kinds are among 1111 and 9 and it states
-- `deleted_at IS NULL`, as every relay read does. It holds no other kind, so
-- its pending list stays small between vacuums.
--
-- Rollout: production prebuilds it concurrently, per partition, with
-- scripts/maintenance/estiva_conversation_tags_index.sql; this migration then
-- only checks it. With BUZZ_AUTO_MIGRATE on and nothing prebuilt, it builds
-- the index inline under the budgets below, as 0049 does (docs/database.md
-- Rule 6). That build scans every row of `events`, not only the comments, so
-- on a large table it can pass the budget and stop the relay: prebuild first.
SET LOCAL lock_timeout = '1s';
SET LOCAL statement_timeout = '5s';
SET LOCAL search_path = public, pg_catalog;
-- IF NOT EXISTS still requests a writer-conflicting ShareLock before checking
-- whether the index exists. Bypass CREATE entirely for a prebuilt index, then
-- validate it below; a failed concurrent build must never count as success.
DO $$
BEGIN
    IF to_regclass('public.idx_events_conversation_tags') IS NULL THEN
        CREATE INDEX idx_events_conversation_tags ON public.events
            USING gin (tags jsonb_path_ops)
            WHERE kind IN (1111, 9) AND deleted_at IS NULL;
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_index i
        JOIN pg_class c ON c.oid = i.indexrelid
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relname = 'idx_events_conversation_tags'
          AND i.indisvalid AND i.indisready AND i.indislive
          AND pg_get_indexdef(i.indexrelid) =
              'CREATE INDEX idx_events_conversation_tags ON ONLY public.events USING gin (tags jsonb_path_ops) WHERE ((kind = ANY (ARRAY[1111, 9])) AND (deleted_at IS NULL))'
    ) THEN
        RAISE EXCEPTION 'Migration 20261221114356 stopped: idx_events_conversation_tags is invalid or has a different definition. Drop it, build it again with scripts/maintenance/estiva_conversation_tags_index.sql, then migrate again.';
    END IF;
END $$;
