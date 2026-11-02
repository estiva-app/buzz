-- Estiva: the words of each indexed file's current fields (SPEC §6.13;
-- migrations/1005_file_search.sql). Written only by the relay, in Rust,
-- inside the admitted transaction that changes them.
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
