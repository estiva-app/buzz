-- Estiva: a key let into the workspace only to do a job, such as an app's
-- listing key or an operator's, is a service (SPEC §3.4). It may write like
-- any member, is published in kind:13534 as a fourth `service` element of its
-- member tag, and is on no team: the Company team holds every member that is
-- not a service. The constant default fills existing rows without a table
-- rewrite and marks none; the operator marks existing services once.
SET LOCAL lock_timeout = '5s';

ALTER TABLE relay_members
    ADD COLUMN service BOOLEAN NOT NULL DEFAULT FALSE;
