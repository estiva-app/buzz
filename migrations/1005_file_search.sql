-- Estiva: search finds a file by the words of its current fields (ALO-3,
-- SPEC §6.13).
--
-- One row per indexed file (today a project, kind:30850), keyed by its
-- address. The relay rewrites it in Rust, in the admitted transaction that
-- accepts a change to one of its word fields, a first record, or a deletion
-- of either, under the file's lock: the words of its current title (weight
-- A), summary (B), key (C) and text (D), never a text's raw JSON. `home` is
-- the file's home Folder (its first record's `h`, else `buzz-channel`), which
-- a reader must be able to read to find it. `search_text` keeps the text's
-- words so a hit can show the words around the match.
--
-- A tenant-owned table with no fence, per docs/database.md's checklist: every
-- writer goes through community admission, and deletion purges it. No
-- foreign key (Rule 1). Rows for files written before this migration come
-- from the relay's startup backfill, which runs before NIP-11 advertises
-- `file_search`.
--
-- Lock note: a new, empty table; the index build is instant.
SET LOCAL lock_timeout = '5s';

CREATE TABLE file_search (
    community_id UUID NOT NULL,
    file_kind INTEGER NOT NULL,
    file_pubkey BYTEA NOT NULL CHECK (length(file_pubkey) = 32),
    file_d TEXT NOT NULL,
    home UUID,
    deleted BOOLEAN NOT NULL DEFAULT false,
    search_tsv TSVECTOR NOT NULL,
    search_text TEXT NOT NULL,
    PRIMARY KEY (community_id, file_kind, file_pubkey, file_d)
);

CREATE INDEX file_search_words ON file_search USING GIN (search_tsv);
