-- Store every private team's own archive change where the team's name and
-- members are, as the relay does for each new one since the release that
-- carries `is_private_team_archive` (ingest.rs; SPEC §3). Before it, such a
-- change was stored inside the team, so nobody outside it read that the team
-- was archived.
-- why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/whether-a-private-team-is-archived-is-read-by-the-whole-company.md
--
-- A row moves only when all of these hold, the same test the relay makes:
--   * it is a `kind:1851` not deleted, stored in a channel that is a private
--     team (it carries a `front` and is not itself one);
--   * it changes `archived`, as `field` or as `set`;
--   * its only `a` is that team's own `39000:<relay>:<team>`.
-- It moves to the community's home channel (the nil uuid), where the relay
-- stores a global event. Nothing else changes; the relay reads a team's
-- archive from both places, so the move changes no team's state.
--
-- Run with psql after every relay runs the release above, from the
-- repository root, naming the relay's public key in hex:
--   psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -v relay=<hex> \
--     -f scripts/maintenance/private_team_archive_global.sql
-- Safe to rerun: a moved row no longer matches. It prints how many moved.
--
-- Run it only once the new relay serves every request: the old one reads a
-- team's archive from the team's channel alone, so a moved row would read
-- as no archive there. Check the relay's /_status build first.
--
-- The way back, should the relay go back to storing these inside: every
-- global kind:1851 whose h names a private team returns to that team.
--   UPDATE public.events e SET channel_id = c.id
--   FROM public.channels c
--   WHERE e.kind = 1851 AND e.channel_id = '00000000-0000-0000-0000-000000000000'
--     AND c.community_id = e.community_id AND c.front IS NOT NULL AND c.front_of IS NULL
--     AND jsonb_path_exists(e.tags, 'strict $[*] ? (@[0] == "h")')
--     AND c.id::text = jsonb_path_query_first(e.tags, 'strict $[*] ? (@[0] == "h")[1]') #>> '{}';
\set ON_ERROR_STOP on

WITH moved AS (
    UPDATE public.events AS e
    SET channel_id = '00000000-0000-0000-0000-000000000000'
    FROM public.channels AS c
    WHERE e.kind = 1851
      AND e.deleted_at IS NULL
      AND c.community_id = e.community_id
      AND c.id = e.channel_id
      AND c.front IS NOT NULL
      AND c.front_of IS NULL
      AND jsonb_path_exists(e.tags, 'strict $[*] ? ((@[0] == "field" || @[0] == "set") && @[1] == "archived")')
      AND jsonb_path_query_array(e.tags, 'strict $[*] ? (@[0] == "a")')
          = jsonb_build_array(jsonb_build_array('a', '39000:' || :'relay' || ':' || c.id::text))
      -- It changes archived and no other field.
      AND NOT jsonb_path_exists(e.tags, 'strict $[*] ? ((@[0] == "field" || @[0] == "set") && @[1] != "archived")')
      -- Only an archive the relay counts, signed by the team's own owner or
      -- admin, or, on a team with no owner, by the workspace's owner or
      -- admin. A member's archive, and an agent's, stay inside.
      AND (
          EXISTS (
              SELECT 1 FROM public.channel_members m
              WHERE m.community_id = c.community_id
                AND m.channel_id = c.id
                AND m.pubkey = e.pubkey
                AND m.role IN ('owner', 'admin')
                AND m.removed_at IS NULL
          )
          OR (
              NOT EXISTS (
                  SELECT 1 FROM public.channel_members o
                  WHERE o.community_id = c.community_id
                    AND o.channel_id = c.id
                    AND o.role = 'owner'
                    AND o.removed_at IS NULL
              )
              AND EXISTS (
                  SELECT 1 FROM public.relay_members w
                  WHERE w.community_id = c.community_id
                    AND w.pubkey = encode(e.pubkey, 'hex')
                    AND w.role IN ('owner', 'admin')
              )
          )
      )
    RETURNING e.id
)
SELECT count(*) AS private_team_archives_moved FROM moved;
