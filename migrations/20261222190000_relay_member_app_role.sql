-- Estiva: a workspace adds an app by letting its key in with the role `app`
-- (SPEC §2.1). Only such a key's app manifest is to count there.
--
-- An app is always a service (1006): it is nobody, and is on no team. The
-- second check holds that for every writer, so the published roster entry is
-- always `["member", <key>, "app", "service"]`.
--
-- No row changes here. A relay that predates the role reads `app` as neither
-- admin nor owner, so a rollback gives an app nothing.
--
-- Lock note: relay_members holds one row per admitted key, so both checks scan
-- it in passing.
SET LOCAL lock_timeout = '5s';

ALTER TABLE relay_members
    DROP CONSTRAINT relay_members_role_check,
    ADD CONSTRAINT relay_members_role_check CHECK (role IN ('owner', 'admin', 'member', 'app')),
    ADD CONSTRAINT relay_members_app_is_service CHECK (role <> 'app' OR service);
