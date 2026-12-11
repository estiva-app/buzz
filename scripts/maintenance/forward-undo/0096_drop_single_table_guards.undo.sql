-- Forward undo for upstream 0096_drop_single_table_guards.sql (BUZ-2 draft; never run unless the merged relay needs it).
-- Restores trg_channels_community_id_immutable: a channel never moves to another community. Front pairing leaned on it. Only this guard of 0096's is restored; the community-deletion guards are upstream's alone.
-- Captured from production's schema before the merge (migrations/REHEARSAL.md).
-- Use: copy into migrations/ as a new 14-digit timestamped migration and release it; never
-- roll the image back (FORK.md, "Undo is forward only"). A trigger on events takes ACCESS
-- EXCLUSIVE on every partition: run it in a quiet minute, or out of band before the release.
CREATE OR REPLACE FUNCTION public.channels_community_id_immutable()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    IF NEW.community_id IS DISTINCT FROM OLD.community_id THEN
        RAISE EXCEPTION 'channels.community_id is immutable (channel % cannot be re-tenanted)', OLD.id
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$function$
;

CREATE TRIGGER trg_channels_community_id_immutable BEFORE UPDATE ON public.channels FOR EACH ROW EXECUTE FUNCTION channels_community_id_immutable();
