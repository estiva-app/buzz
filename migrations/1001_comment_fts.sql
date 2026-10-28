-- NIP-22 kind:1111 comments are searchable.
--
-- A file's conversation — a Peek bare-file topic's, a Ship issue's — is
-- written as kind:1111 anchored at the file's address, and a launcher that
-- searches messages has to find them: 140 on the Estiva relay as of
-- 2026-09-20, and a NIP-50 `search` over `kinds: [1111]` answered none of
-- them, because the positive allowlist from migration 0008 (and the
-- out-of-band maintenance script for populated databases) lists
-- 0, 9, 40002, 45001, 45003 and nothing else. A comment is a message in
-- every sense the allowlist was written for: authored prose in a channel the
-- reader is a member of, gated by the same channel membership as kind:9.
--
-- Same shape as 0033 (kind:30179): PostgreSQL cannot alter a generated
-- expression in place, so capture the current expression, drop the column,
-- and re-add it wrapped with the new inclusion. On a fresh install (0008's
-- allowlist) this adds 1111 to what is indexed; on a brownfield database
-- still running the legacy negative skip-set (0001/0005), 1111 was already
-- indexed and the wrap changes nothing. Every other kind keeps whatever
-- policy the database had before.
--
-- Operational cost: the same as 0033 and 0014 — DROP COLUMN + ADD ...
-- GENERATED ... STORED rewrites the events heap and rebuilds the GIN index
-- under ACCESS EXCLUSIVE inside the migration transaction, with no
-- lock_timeout. Expect relay downtime proportional to the size of events;
-- operators with large brownfield databases should schedule a window.
DO $$
DECLARE
    existing_expression TEXT;
BEGIN
    SELECT pg_get_expr(d.adbin, d.adrelid)
      INTO existing_expression
      FROM pg_attrdef d
      JOIN pg_attribute a
        ON a.attrelid = d.adrelid
       AND a.attnum = d.adnum
     WHERE d.adrelid = 'events'::regclass
       AND a.attname = 'search_tsv';

    IF existing_expression IS NULL THEN
        RAISE EXCEPTION 'events.search_tsv generated expression not found';
    END IF;

    ALTER TABLE events DROP COLUMN search_tsv;
    EXECUTE format(
        'ALTER TABLE events ADD COLUMN search_tsv TSVECTOR GENERATED ALWAYS AS (CASE WHEN kind = 1111 THEN to_tsvector(''simple'', content) ELSE (%s) END) STORED',
        existing_expression
    );
    CREATE INDEX idx_events_search_tsv ON events USING GIN (search_tsv);
END $$;
