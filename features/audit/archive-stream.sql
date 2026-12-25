-- SPDX-License-Identifier: Apache-2.0
-- Operator-approved stream retirement on an isolated database. Never run
-- automatically during a restore. Preserve all tables and their identities.
\set ON_ERROR_STOP on
BEGIN;
SET LOCAL lock_timeout = '5s';
SELECT set_config('cp_audit.approval', :'approval', true) AS received \gset
DO $$
DECLARE
    checkpoint record;
    destination text;
BEGIN
    PERFORM pg_advisory_xact_lock(6723901,73524);
    LOCK TABLE public.cp_audit_cursor_v1, public.cp_audit_stream_v1, public.cp_audit_journal_v1 IN ACCESS EXCLUSIVE MODE;
    SELECT s.stream_id,s.tail,d.ack INTO STRICT checkpoint
        FROM public.cp_audit_stream_v1 s JOIN public.cp_audit_cursor_v1 d USING(singleton);
    IF current_setting('cp_audit.approval')<>format('archive:%s:%s:%s', checkpoint.stream_id, checkpoint.tail, checkpoint.ack) THEN
        RAISE EXCEPTION 'Missing or stale stream retirement approval';
    END IF;
    destination := 'cp_audit_retired_' || checkpoint.stream_id;
    EXECUTE format('CREATE SCHEMA %I',destination);
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM PUBLIC',destination);
    EXECUTE format('ALTER TABLE public.cp_audit_journal_v1 SET SCHEMA %I',destination);
    EXECUTE format('ALTER TABLE public.cp_audit_cursor_v1 SET SCHEMA %I',destination);
    EXECUTE format('ALTER TABLE public.cp_audit_stream_v1 SET SCHEMA %I',destination);
    -- Leave the source triggers in place. They fail closed until a durable
    -- Core initializes a new, independently identified public stream.
END $$;
COMMIT;
