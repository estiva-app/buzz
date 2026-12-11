-- Forward undo for upstream 0104_drop_event_table_community_fks.sql (BUZ-2 draft; never run unless the merged relay needs it).
-- Restores the foreign key from events to their community. Postgres refuses NOT VALID on a
-- partitioned table, so this add checks every partition while it holds the lock (47,560
-- events on 11 Dec 2026): run it out of band, not inside the relay's migration budget.
-- Captured from production's schema before the merge (migrations/REHEARSAL.md).
-- Use: copy into migrations/ as a new 14-digit timestamped migration and release it; never
-- roll the image back (FORK.md, "Undo is forward only"). A trigger on events takes ACCESS
-- EXCLUSIVE on every partition: run it in a quiet minute, or out of band before the release.
-- delivery_log's key is left out: upstream 20261209173346 drops the table.

ALTER TABLE events ADD CONSTRAINT events_community_id_fkey FOREIGN KEY (community_id) REFERENCES communities(id);
