-- Objects are searchable by title, and an issue by its ref.
--
-- Typing `[` in Ship or Peek to reference a file from another Folder needs
-- the relay to find it by name: a NIP-50 `search` over kinds 30850/30851/
-- 30840 answered nothing on the Estiva relay (2026-10-03), because the
-- fresh-install allowlist (0008, 0035) indexes content of 0, 9, 1111, 40002,
-- 45001 and 45003 only. SPEC §5 (Search) now says what a relay SHOULD index:
--
--   * An object — any kind 30000–39999 except the relay-signed NIP-29 block
--     39000–39009 — indexes its root `title` tag, and an issue (30851) also
--     its root `ref`. Never its `content`: a description is not a name, and
--     a new object kind is findable with no migration.
--   * A kind:1851 change indexes its `value` only when `field` is `title`
--     and its `a` names such an object, or `field` is `ref` and its `a` is a
--     30851. A rename is found by its new title before any client folds it.
--     Every other 1851 indexes NULL, so a status note is not searchable on
--     any install, brownfield or fresh.
--
-- A hit is a candidate, not the current state: an old title and the 1851s of
-- a deleted root still match, and the client folds before it shows one.
-- Access is unchanged — every hit is re-authorized like a read.
--
-- The `a` is matched by regex, never cast, so a malformed `a` cannot fail an
-- INSERT. Tags are read with a strict jsonpath (lax mode unwraps each tag
-- array, so `@[0]` never names it), the length checked inside the filter
-- where an error is a non-match, and `silent` on top: a one-element tag or
-- a non-array element yields NULL, never an error. The private kinds 0014/0033 and schema.sql exclude in this range
-- (30179, 30300, 30350, 30622) stay NULL whatever tags they carry, and so
-- does kind:30078: NIP-78 application data, not an object, and the carrier
-- of NIP-RS read state, which only its author may read. A kind:1851 aimed at
-- one of those kinds is NULL too, or its title would be findable through the
-- change while the root is not.
--
-- On a brownfield database still running the legacy negative skip-set, an
-- object kind's content (a 30023 article body, say) was indexed and now its
-- title is instead. Every kind outside this range keeps the policy the
-- database had before.
--
-- Operational cost: the same as 0033 and 0035 — DROP COLUMN + ADD ...
-- GENERATED ... STORED rewrites the events heap and rebuilds the GIN index
-- under ACCESS EXCLUSIVE inside the migration transaction, with no
-- lock_timeout. Expect relay downtime proportional to the size of events.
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
        $expr$ALTER TABLE events ADD COLUMN search_tsv TSVECTOR GENERATED ALWAYS AS (CASE
            WHEN kind IN (30078, 30179, 30300, 30350, 30622) THEN NULL::tsvector
            WHEN kind = 1851 THEN CASE
                WHEN ((jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "field" && @.size() >= 2)[1]', '{}', true) #>> '{}') = 'title'
                      AND (jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "a" && @.size() >= 2)[1]', '{}', true) #>> '{}') ~ '^3[0-9]{4}:'
                      AND (jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "a" && @.size() >= 2)[1]', '{}', true) #>> '{}') !~ '^(3900[0-9]|30078|30179|30300|30350|30622):')
                  OR ((jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "field" && @.size() >= 2)[1]', '{}', true) #>> '{}') = 'ref'
                      AND (jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "a" && @.size() >= 2)[1]', '{}', true) #>> '{}') ~ '^30851:')
                THEN to_tsvector('simple', COALESCE(jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "value" && @.size() >= 2)[1]', '{}', true) #>> '{}', ''))
                ELSE NULL::tsvector
            END
            WHEN kind BETWEEN 30000 AND 39999 AND kind NOT BETWEEN 39000 AND 39009 THEN to_tsvector('simple',
                COALESCE(jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "title" && @.size() >= 2)[1]', '{}', true) #>> '{}', '')
                || CASE WHEN kind = 30851
                        THEN ' ' || COALESCE(jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "ref" && @.size() >= 2)[1]', '{}', true) #>> '{}', '')
                        ELSE '' END)
            ELSE (%s)
        END) STORED$expr$,
        existing_expression
    );
    CREATE INDEX idx_events_search_tsv ON events USING GIN (search_tsv);
END $$;
