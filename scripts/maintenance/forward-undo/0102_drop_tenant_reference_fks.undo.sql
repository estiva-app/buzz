-- Forward undo for upstream 0102_drop_tenant_reference_fks.sql (BUZ-2 draft; never run unless the merged relay needs it).
-- Restores the foreign keys from a member, read frontier, thread or agent owner to its channel or user.
-- Captured from production's schema before the merge (migrations/REHEARSAL.md).
-- Use: copy into migrations/ as a new 14-digit timestamped migration and release it; never
-- roll the image back (FORK.md, "Undo is forward only"). A trigger on events takes ACCESS
-- EXCLUSIVE on every partition: run it in a quiet minute, or out of band before the release.
ALTER TABLE channel_members ADD CONSTRAINT channel_members_community_id_channel_id_fkey FOREIGN KEY (community_id, channel_id) REFERENCES channels(community_id, id) ON DELETE CASCADE NOT VALID;
ALTER TABLE channel_members VALIDATE CONSTRAINT channel_members_community_id_channel_id_fkey;

ALTER TABLE personal_read_frontiers ADD CONSTRAINT personal_read_frontiers_community_id_actor_fkey FOREIGN KEY (community_id, actor) REFERENCES personal_read_accounts(community_id, actor) ON DELETE CASCADE NOT VALID;
ALTER TABLE personal_read_frontiers VALIDATE CONSTRAINT personal_read_frontiers_community_id_actor_fkey;

ALTER TABLE personal_read_frontiers ADD CONSTRAINT personal_read_frontiers_community_id_channel_id_fkey FOREIGN KEY (community_id, channel_id) REFERENCES channels(community_id, id) ON DELETE CASCADE NOT VALID;
ALTER TABLE personal_read_frontiers VALIDATE CONSTRAINT personal_read_frontiers_community_id_channel_id_fkey;

ALTER TABLE thread_metadata ADD CONSTRAINT thread_metadata_community_id_channel_id_fkey FOREIGN KEY (community_id, channel_id) REFERENCES channels(community_id, id) NOT VALID;
ALTER TABLE thread_metadata VALIDATE CONSTRAINT thread_metadata_community_id_channel_id_fkey;

ALTER TABLE users ADD CONSTRAINT users_community_id_agent_owner_pubkey_fkey FOREIGN KEY (community_id, agent_owner_pubkey) REFERENCES users(community_id, pubkey) ON DELETE SET NULL NOT VALID;
ALTER TABLE users VALIDATE CONSTRAINT users_community_id_agent_owner_pubkey_fkey;
