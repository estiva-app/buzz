-- Estiva: a list reads each current change's short tags from the row that
-- names it (SAPOCW-10, SPEC §6.13).
--
-- `light_tags` is the change's tags without any value, which is all the fold
-- reads. A list worked them out from `events` on every read, unpacking the
-- whole text of every page and project it lists: 905 files took 160-195 ms of
-- database time that way on production, and 41-47 ms without those tags.
--
-- `light_tags_of` is the change they were taken from. A relay that predates
-- the columns replaces `change_id` and leaves both as they were, so a reader
-- uses `light_tags` only where `light_tags_of = change_id`, and works them out
-- from `events` otherwise. `light_tags` is also left empty for a change with
-- very many tags, which would be copied into a row for each field it sets.
--
-- The relay writes them in Rust, with the row. Existing rows are filled by its
-- startup backfill, which rewrites every file (docs/data-backfills.md): this
-- file writes no rows.
--
-- Lock note: nullable columns with no default, so the table is not rewritten.
SET LOCAL lock_timeout = '5s';

ALTER TABLE file_field_heads
    ADD COLUMN light_tags JSONB,
    ADD COLUMN light_tags_of BYTEA;
