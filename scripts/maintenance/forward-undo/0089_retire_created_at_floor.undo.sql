-- Forward undo for upstream 0089_retire_created_at_floor.sql (BUZ-2 draft; never run unless the merged relay needs it).
-- Restores the commit-time floor on events (a change dated in the past is refused). Our file changes, the Company list and team lists leaned on it (FORK.md, Our writes).
-- Captured from production's schema before the merge (migrations/REHEARSAL.md).
-- Inert on its own: the trigger acts only when a connection sets buzz.created_at_floor,
-- and upstream's relay at 6ceb682bbe no longer sets it (it checks the floor in code,
-- replica_fence.rs). To make it bite, the relay must set it on its writer pool only, as
-- the fork did (runtime/mod.rs); never database-wide, or backfills and admin writes of
-- older events are refused too.
-- Use: copy into migrations/ as a new 14-digit timestamped migration and release it; never
-- roll the image back (FORK.md, "Undo is forward only"). A trigger on events takes ACCESS
-- EXCLUSIVE on every partition: run it in a quiet minute, or out of band before the release.
CREATE OR REPLACE FUNCTION public.events_created_at_floor_guard()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
DECLARE
    floor_secs numeric := nullif(current_setting('buzz.created_at_floor', true), '')::numeric;
BEGIN
    IF floor_secs IS NOT NULL
       AND floor_secs > 0
       AND NEW.channel_id IS NOT NULL
       AND NEW.created_at < clock_timestamp() - make_interval(secs => floor_secs)
    THEN
        RAISE EXCEPTION
            'events.created_at % is more than % s before commit time %; below the replica-fence floor',
            NEW.created_at, floor_secs, clock_timestamp()
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$function$
;

CREATE CONSTRAINT TRIGGER events_created_at_floor AFTER INSERT OR UPDATE OF created_at, channel_id ON public.events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION events_created_at_floor_guard();
