-- Estiva: search finds a file by the words of its current save (ALO-3).
--
-- Each current head carries the words of its save, weighted by field so a
-- title match ranks first: title A, summary B, key C (a project's), text D.
-- The relay writes them with the head upsert, in the transaction that
-- advances the head, from the fields it reads in Rust: the text is the words
-- of `content` in a format the save names (`content-format`, SPEC §13.4),
-- never `content` raw. `search_text` keeps those words so a hit can show the
-- words around the match (ts_headline needs the text, not only the vector).
-- A delete writes NULL; a redacted head is excluded by its event's
-- `deleted_at`, as every current-state read already does.
--
-- Old revisions are never indexed: search covers each file's current version
-- only (record every-file-is-an-artifact-the-relay-keeps-in-order).
--
-- No backfill. A head written before this migration has NULL words and is
-- found again by its next save. On the Estiva relay (2026-10-30) only probe
-- projects are artifacts; no app writes one yet.
--
-- Lock note: plain CREATE INDEX, as 0027 explains: sqlx runs each migration in
-- a transaction, where CONCURRENTLY cannot run. `artifact_heads` holds one
-- row per artifact, a few dozen on the Estiva relay, so the SHARE lock is
-- brief. An operator with a large table may pre-build it by hand:
--
--   CREATE INDEX CONCURRENTLY artifact_heads_search
--       ON artifact_heads USING GIN (search_tsv);
--
-- IF NOT EXISTS then makes the index statement a no-op.
SET LOCAL lock_timeout = '5s';

ALTER TABLE artifact_heads
    ADD COLUMN IF NOT EXISTS search_tsv TSVECTOR,
    ADD COLUMN IF NOT EXISTS search_text TEXT;

CREATE INDEX IF NOT EXISTS artifact_heads_search
    ON artifact_heads USING GIN (search_tsv);
