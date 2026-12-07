-- Estiva: a private team's two rooms (PRI-2, SPEC §3).
--
-- A private team is its inside group: the team's id, link, chat and member
-- list. Its front is a second, open group the whole company reads, made by the
-- relay when a private group becomes a team. `front` on the inside names its
-- front; `front_of` on the front names its team. The relay sets both once,
-- together, and nothing changes them.
-- why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/a-private-teams-id-is-its-inside-room.md
--
-- Nullable with no default, so existing rows are untouched and no table is
-- rewritten; a group with neither is every group there was before.
SET LOCAL lock_timeout = '5s';

ALTER TABLE channels
    ADD COLUMN front UUID,
    ADD COLUMN front_of UUID;

CREATE UNIQUE INDEX idx_channels_front_of ON channels (community_id, front_of)
    WHERE front_of IS NOT NULL;
