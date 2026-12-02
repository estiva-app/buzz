-- Estiva: a converted file's forms (SPEC §6.15; migrations/1008_file_forms.sql).
-- Written only by the relay, in Rust, inside the admitted transaction that
-- stores a file's new form or its `form` change.
CREATE TABLE file_forms (
    community_id UUID NOT NULL,
    d TEXT NOT NULL,
    first_form TEXT NOT NULL,
    current_form TEXT NOT NULL,
    PRIMARY KEY (community_id, d)
);
