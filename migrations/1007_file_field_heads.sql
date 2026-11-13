-- Estiva: each file field's current change, kept as it is written (ALO-25,
-- SPEC §6.2, §6.13).
--
-- One row per (file, Folder, field): the change a list returns for it, by
-- §6.3's order (a trusted `ts`, else `created_at`, then the higher id), so a
-- list of files costs one row per field however many changes they have had.
-- `file` is the change's first `a` as written, `folder` its first `h` (''
-- when it has none); a `member:<P>` set to `false` by anyone but `P` is never
-- a row, as a reader ignores it (§11.8). The fold still picks among Folders.
--
-- The relay writes it in Rust, under the file's lock, in the admitted
-- transaction that stores a change or deletes one. Rows for changes stored
-- before this migration, or by a relay that predates it, come from the
-- relay's startup backfill, which rewrites every file and checks the table
-- against a fold of the stored changes; lists read it only after that check
-- finds no difference (docs/database.md: expand, deploy, backfill, switch).
--
-- A tenant-owned table with no fence, per docs/database.md's checklist: every
-- writer goes through community admission, and deletion purges it. No
-- foreign key (Rule 2).
--
-- Lock note: a new, empty table; the index build is instant.
SET LOCAL lock_timeout = '5s';

CREATE TABLE file_field_heads (
    community_id UUID NOT NULL,
    file TEXT NOT NULL,
    folder TEXT NOT NULL,
    field TEXT NOT NULL,
    change_id BYTEA NOT NULL,
    change_created_at TIMESTAMPTZ NOT NULL,
    order_ms BIGINT NOT NULL,
    PRIMARY KEY (community_id, file, folder, field)
);
