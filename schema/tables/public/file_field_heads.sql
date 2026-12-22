-- Estiva: each file field's current change (SPEC §6.2, §6.13;
-- migrations/1007_file_field_heads.sql, 20261222132429). Written only by the relay, in Rust,
-- inside the admitted transaction that stores or deletes a change.
CREATE TABLE file_field_heads (
    community_id UUID NOT NULL,
    file TEXT NOT NULL,
    folder TEXT NOT NULL,
    field TEXT NOT NULL,
    change_id BYTEA NOT NULL,
    change_created_at TIMESTAMPTZ NOT NULL,
    order_ms BIGINT NOT NULL,
    -- The change's tags without any value, and the change they were taken from;
    -- read only where that is still change_id.
    light_tags JSONB,
    light_tags_of BYTEA,
    PRIMARY KEY (community_id, file, folder, field)
);
