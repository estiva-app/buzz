-- Forward undo for upstream 0103_drop_community_fks.sql (BUZ-2 draft; never run unless the merged relay needs it).
-- Restores the foreign keys from our tables' rows to their community.
-- Captured from production's schema before the merge (migrations/REHEARSAL.md).
-- Use: copy into migrations/ as a new 14-digit timestamped migration and release it; never
-- roll the image back (FORK.md, "Undo is forward only"). A trigger on events takes ACCESS
-- EXCLUSIVE on every partition: run it in a quiet minute, or out of band before the release.
ALTER TABLE channel_members ADD CONSTRAINT channel_members_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE channel_members VALIDATE CONSTRAINT channel_members_community_id_fkey;

ALTER TABLE channels ADD CONSTRAINT channels_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE channels VALIDATE CONSTRAINT channels_community_id_fkey;

ALTER TABLE event_mentions ADD CONSTRAINT event_mentions_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE event_mentions VALIDATE CONSTRAINT event_mentions_community_id_fkey;

ALTER TABLE parameterized_event_watermarks ADD CONSTRAINT parameterized_event_watermarks_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE parameterized_event_watermarks VALIDATE CONSTRAINT parameterized_event_watermarks_community_id_fkey;

ALTER TABLE personal_read_accounts ADD CONSTRAINT personal_read_accounts_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE personal_read_accounts VALIDATE CONSTRAINT personal_read_accounts_community_id_fkey;

ALTER TABLE reactions ADD CONSTRAINT reactions_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE reactions VALIDATE CONSTRAINT reactions_community_id_fkey;

ALTER TABLE relay_members ADD CONSTRAINT relay_members_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE relay_members VALIDATE CONSTRAINT relay_members_community_id_fkey;

ALTER TABLE thread_metadata ADD CONSTRAINT thread_metadata_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE thread_metadata VALIDATE CONSTRAINT thread_metadata_community_id_fkey;

ALTER TABLE users ADD CONSTRAINT users_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id) NOT VALID;
ALTER TABLE users VALIDATE CONSTRAINT users_community_id_fkey;
