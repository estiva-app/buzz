-- Forward undo for upstream 0090_retire_community_write_fence.sql (BUZ-2 draft; never run unless the merged relay needs it).
-- Restores the write fence: no write lands in a community being deleted or quiesced. Every write of ours leaned on it; a front following its team writes on the pool with no admission step.
-- Captured from production's schema before the merge (migrations/REHEARSAL.md).
-- Use: copy into migrations/ as a new 14-digit timestamped migration and release it; never
-- roll the image back (FORK.md, "Undo is forward only"). A trigger on events takes ACCESS
-- EXCLUSIVE on every partition: run it in a quiet minute, or out of band before the release.
-- The fence calls community_deletion_lock_key(), which upstream 0094 drops: restored first.
CREATE OR REPLACE FUNCTION public.community_deletion_lock_key(target uuid) RETURNS bigint
    LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
    AS $$
    SELECT hashtextextended('buzz-community-deletion:' || target::text, 0)
$$;

CREATE OR REPLACE FUNCTION public.assert_community_write_allowed(target uuid)
 RETURNS void
 LANGUAGE plpgsql
AS $function$
DECLARE
    lifecycle TEXT;
    generation BIGINT;
    executor_community TEXT;
    executor_generation TEXT;
    serving_community TEXT;
    serving_lease_id TEXT;
    serving_owner TEXT;
    serving_generation TEXT;
    serving_fence_generation TEXT;
    serving_lease_valid BOOLEAN := false;
BEGIN
    -- The fence proof depends on a fresh statement snapshot after the shared
    -- advisory lock is granted. Pinned RR/Serializable snapshots can retain a
    -- pre-fence lifecycle or executor generation and resurrect tenant data.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'community writes require READ COMMITTED isolation'
            USING ERRCODE = 'invalid_transaction_state';
    END IF;
    -- Nullable operator-attribution rows without a tenant are unrelated.
    IF target IS NULL THEN
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock_shared(community_deletion_lock_key(target));
    SELECT deletion_state, deletion_fence_generation
      INTO lifecycle, generation
      FROM communities
     WHERE id = target;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'community write rejected: community % is missing', target
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
    -- Authorization is evaluated independently for every community checked.
    executor_community := current_setting('buzz.deletion_executor_community', true);
    executor_generation := current_setting('buzz.deletion_fence_generation', true);
    IF executor_community = target::TEXT
       AND executor_generation ~ '^[0-9]+$'
       AND executor_generation::BIGINT = generation THEN
        RETURN;
    END IF;
    -- A serving mutation admitted before quiescing may finish only while its
    -- exact durable lease remains current and bound to this fence generation.
    serving_community := current_setting('buzz.serving_write_community', true);
    serving_lease_id := current_setting('buzz.serving_write_lease_id', true);
    serving_owner := current_setting('buzz.serving_write_owner', true);
    serving_generation := current_setting('buzz.serving_write_generation', true);
    serving_fence_generation := current_setting('buzz.serving_write_fence_generation', true);
    IF lifecycle IN ('active', 'quiescing')
       AND serving_community = target::TEXT
       AND serving_lease_id ~ '^[0-9a-fA-F-]{36}$'
       AND serving_generation ~ '^[0-9]+$'
       AND serving_fence_generation ~ '^[0-9]+$'
       AND serving_fence_generation::BIGINT = generation THEN
        SELECT EXISTS(
            SELECT 1 FROM community_serving_write_leases lease
             WHERE lease.id = serving_lease_id::UUID
               AND lease.community_id = target
               AND lease.owner = serving_owner
               AND lease.generation = serving_generation::BIGINT
               AND lease.fence_generation = serving_fence_generation::BIGINT
               AND lease.lease_until >= now()
        ) INTO serving_lease_valid;
        IF serving_lease_valid THEN
            RETURN;
        END IF;
    END IF;
    IF lifecycle <> 'active' THEN
        RAISE EXCEPTION 'community write fenced: community % generation %', target, generation
            USING ERRCODE = 'object_not_in_prerequisite_state';
    END IF;
END
$function$
;

CREATE OR REPLACE FUNCTION public.attach_community_write_fence(target regclass)
 RETURNS void
 LANGUAGE plpgsql
AS $function$
DECLARE
    relation_name NAME;
BEGIN
    SELECT c.relname
      INTO relation_name
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE c.oid = target
       AND n.nspname = current_schema()
       AND c.relkind IN ('r', 'p')
       AND NOT c.relispartition;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'community write fence target % is not a table in the current schema', target
            USING ERRCODE = 'wrong_object_type';
    END IF;
    IF community_write_fence_excluded_table(relation_name) THEN
        RETURN;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute
         WHERE attrelid = target AND attname = 'community_id' AND NOT attisdropped
    ) THEN
        RAISE EXCEPTION 'community write fence target % has no community_id', target
            USING ERRCODE = 'undefined_column';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger
         WHERE tgrelid = target
           AND tgname = 'community_write_fence_' || relation_name
           AND NOT tgisinternal
    ) THEN
        EXECUTE format(
            'CREATE TRIGGER %I BEFORE INSERT OR UPDATE OR DELETE ON %s '
            'FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence()',
            'community_write_fence_' || relation_name,
            target
        );
    END IF;
END
$function$
;

CREATE OR REPLACE FUNCTION public.community_write_allowed(target uuid)
 RETURNS boolean
 LANGUAGE plpgsql
AS $function$
DECLARE
    lifecycle TEXT;
BEGIN
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION 'community writes require READ COMMITTED isolation'
            USING ERRCODE = 'invalid_transaction_state';
    END IF;
    IF target IS NULL THEN
        RETURN true;
    END IF;
    PERFORM pg_advisory_xact_lock_shared(community_deletion_lock_key(target));
    SELECT deletion_state
      INTO lifecycle
      FROM communities
     WHERE id = target;
    RETURN FOUND AND lifecycle = 'active';
END
$function$
;

CREATE OR REPLACE FUNCTION public.community_write_fence_excluded_table(target name)
 RETURNS boolean
 LANGUAGE sql
 IMMUTABLE PARALLEL SAFE STRICT
AS $function$
    SELECT target::TEXT = ANY (ARRAY[
        'community_deletion_requests', 'community_deletion_approvals',
        'community_deletion_checkpoints', 'community_serving_write_leases',
        'community_deletion_executor_heartbeats', 'product_feedback',
        'rate_limit_violations', 'operator_listener_outbox'
    ]::TEXT[])
$function$
;

CREATE OR REPLACE FUNCTION public.enforce_community_write_fence()
 RETURNS trigger
 LANGUAGE plpgsql
AS $function$
BEGIN
    IF TG_OP = 'INSERT' THEN
        PERFORM assert_community_write_allowed(NEW.community_id);
    ELSIF TG_OP = 'DELETE' THEN
        PERFORM assert_community_write_allowed(OLD.community_id);
    ELSIF OLD.community_id IS NOT DISTINCT FROM NEW.community_id THEN
        PERFORM assert_community_write_allowed(OLD.community_id);
    ELSIF OLD.community_id IS NULL THEN
        PERFORM assert_community_write_allowed(NEW.community_id);
    ELSIF NEW.community_id IS NULL THEN
        PERFORM assert_community_write_allowed(OLD.community_id);
    ELSIF OLD.community_id < NEW.community_id THEN
        PERFORM assert_community_write_allowed(OLD.community_id);
        PERFORM assert_community_write_allowed(NEW.community_id);
    ELSE
        PERFORM assert_community_write_allowed(NEW.community_id);
        PERFORM assert_community_write_allowed(OLD.community_id);
    END IF;
    RETURN CASE WHEN TG_OP = 'DELETE' THEN OLD ELSE NEW END;
END
$function$
;

CREATE TRIGGER community_write_fence_api_tokens BEFORE INSERT OR DELETE OR UPDATE ON public.api_tokens FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_archived_identities BEFORE INSERT OR DELETE OR UPDATE ON public.archived_identities FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_artifact_heads BEFORE INSERT OR DELETE OR UPDATE ON public.artifact_heads FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_artifact_revisions BEFORE INSERT OR DELETE OR UPDATE ON public.artifact_revisions FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_audit_log BEFORE INSERT OR DELETE OR UPDATE ON public.audit_log FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_channel_members BEFORE INSERT OR DELETE OR UPDATE ON public.channel_members FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_channels BEFORE INSERT OR DELETE OR UPDATE ON public.channels FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_community_bans BEFORE INSERT OR DELETE OR UPDATE ON public.community_bans FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_community_nip_fi_issuers BEFORE INSERT OR DELETE OR UPDATE ON public.community_nip_fi_issuers FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

-- delivery_log's trigger is left out: upstream 20261209173346 drops the table.

CREATE TRIGGER community_write_fence_event_mentions BEFORE INSERT OR DELETE OR UPDATE ON public.event_mentions FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_events BEFORE INSERT OR DELETE OR UPDATE ON public.events FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_git_repo_names BEFORE INSERT OR DELETE OR UPDATE ON public.git_repo_names FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_join_policy_acceptances BEFORE INSERT OR DELETE OR UPDATE ON public.join_policy_acceptances FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_moderation_actions BEFORE INSERT OR DELETE OR UPDATE ON public.moderation_actions FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_moderation_reports BEFORE INSERT OR DELETE OR UPDATE ON public.moderation_reports FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_parameterized_event_watermarks BEFORE INSERT OR DELETE OR UPDATE ON public.parameterized_event_watermarks FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_personal_read_accounts BEFORE INSERT OR DELETE OR UPDATE ON public.personal_read_accounts FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_personal_read_frontiers BEFORE INSERT OR DELETE OR UPDATE ON public.personal_read_frontiers FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_pubkey_allowlist BEFORE INSERT OR DELETE OR UPDATE ON public.pubkey_allowlist FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_push_leases BEFORE INSERT OR DELETE OR UPDATE ON public.push_leases FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_push_match_queue BEFORE INSERT OR DELETE OR UPDATE ON public.push_match_queue FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_push_wake_outbox BEFORE INSERT OR DELETE OR UPDATE ON public.push_wake_outbox FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_reactions BEFORE INSERT OR DELETE OR UPDATE ON public.reactions FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_relay_invites BEFORE INSERT OR DELETE OR UPDATE ON public.relay_invites FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_relay_members BEFORE INSERT OR DELETE OR UPDATE ON public.relay_members FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_scheduled_workflow_fires BEFORE INSERT OR DELETE OR UPDATE ON public.scheduled_workflow_fires FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

-- subscriptions' trigger is left out: a later upstream migration drops the table.

CREATE TRIGGER community_write_fence_thread_metadata BEFORE INSERT OR DELETE OR UPDATE ON public.thread_metadata FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_users BEFORE INSERT OR DELETE OR UPDATE ON public.users FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_workflow_approvals BEFORE INSERT OR DELETE OR UPDATE ON public.workflow_approvals FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_workflow_runs BEFORE INSERT OR DELETE OR UPDATE ON public.workflow_runs FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();

CREATE TRIGGER community_write_fence_workflows BEFORE INSERT OR DELETE OR UPDATE ON public.workflows FOR EACH ROW EXECUTE FUNCTION enforce_community_write_fence();
