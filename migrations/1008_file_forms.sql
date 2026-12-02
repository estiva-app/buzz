-- Estiva: a converted file's forms (ATO-2, SPEC §6.15).
--
-- A file can become another type and keep its id: each type it has had is a
-- first record of its own (a form) holding the file's id, and one of them is
-- current. One row per file that has more than one form, written when its
-- second form's first record is accepted: `first_form` is the address of the
-- file's earliest first record, which every field's line is kept under
-- (`file_field_heads.file`), and `current_form` the address its `form` field
-- names, the first form until a convert names another. A file with one form
-- has no row, so every read and write of it is what it was.
--
-- The relay writes it in Rust, under the file's lock, in the admitted
-- transaction that stores the new form or the `form` change. A tenant-owned
-- table with no fence, per docs/database.md's checklist: every writer goes
-- through community admission, and deletion purges it. No foreign key (Rule 2).
-- No backfill: no relay accepted a second form before this one.
--
-- Lock note: a new, empty table.
SET LOCAL lock_timeout = '5s';

CREATE TABLE file_forms (
    community_id UUID NOT NULL,
    d TEXT NOT NULL,
    first_form TEXT NOT NULL,
    current_form TEXT NOT NULL,
    PRIMARY KEY (community_id, d)
);
