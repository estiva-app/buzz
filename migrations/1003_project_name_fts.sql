-- A project is searchable by its name.
--
-- 1002 indexes an object by its root `title` tag, but a project root (kind
-- 30850) keeps its name in `name`: Ship writes `d, name, summary,
-- buzz-channel, key`, and only records older than that carry `title`. So no
-- project was ever found by typing its name in Peek's Add file or `[`; one was
-- found only after a rename, through 1002's kind:1851 `field=title` branch
-- (QA-1 on production, 2026-11-02: "Widgets", "build" and "Testing" found
-- topics, issues and documents, and no project).
--
-- SPEC §5.2 now reads an object's title from the root tag(s) its base type's
-- `title` field starts from (TYPES.md `osnova.project`: a 30850's `name`,
-- else `title`), records search-looks-in-the-base-and-every-field-an-added-app-
-- marks-as-words and osnovas-base-types-keep-their-records-and-every-new-type-
-- starts-named. A project indexes both tags, each COALESCEd so a root carrying
-- only one is not NULL (and `concat_ws` is STABLE, which a generated column
-- refuses). A hit stays a candidate: the reader folds the current title,
-- `name` first, before it shows one. Nothing is re-signed and no root changes.
--
-- Kind 30850 is neither private nor relay-signed, so taking it ahead of the
-- existing expression changes nothing for any other kind, on a brownfield or a
-- fresh database alike. The 1851 branches are unchanged, so a rename is still
-- found by its new title.
--
-- Operational cost: the same as 1002 — DROP COLUMN + ADD ... GENERATED ...
-- STORED rewrites the events heap and rebuilds the GIN index under ACCESS
-- EXCLUSIVE inside the migration transaction, with no lock_timeout. Expect
-- relay downtime proportional to the size of events.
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
            WHEN kind = 30850 THEN to_tsvector('simple',
                COALESCE(jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "name" && @.size() >= 2)[1]', '{}', true) #>> '{}', '')
                || ' ' || COALESCE(jsonb_path_query_first(tags, 'strict $[*] ? (@[0] == "title" && @.size() >= 2)[1]', '{}', true) #>> '{}', ''))
            ELSE (%s)
        END) STORED$expr$,
        existing_expression
    );
    CREATE INDEX idx_events_search_tsv ON events USING GIN (search_tsv);
END $$;
