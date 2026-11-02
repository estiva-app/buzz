-- Estiva: the workspace's Company Folder (SPEC §3.4). The relay marks one
-- Folder per workspace and keeps it: published in kind:39000 as a bare
-- `company` tag, set only by the relay, never cleared. The constant default
-- fills existing rows without a table rewrite and marks none; the partial
-- unique index keeps a workspace to one.
SET LOCAL lock_timeout = '5s';

ALTER TABLE channels
    ADD COLUMN company BOOLEAN NOT NULL DEFAULT FALSE;

CREATE UNIQUE INDEX idx_channels_one_company ON channels (community_id)
    WHERE company;
