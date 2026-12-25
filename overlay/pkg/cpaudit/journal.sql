-- SPDX-License-Identifier: Apache-2.0
-- The allocator is transactional. PostgreSQL sequences can leave holes on
-- rollback and do not impose commit order. A short write lock on the stream
-- orders committed rows from all three sources. Delivery locks a different row.
CREATE TABLE IF NOT EXISTS public.cp_audit_stream_v1 (
    singleton boolean PRIMARY KEY CHECK (singleton),
    stream_id text NOT NULL CHECK (stream_id ~ '^[0-9a-f]{32}$'),
    binding text NOT NULL,
    selected text[] NOT NULL,
    tail bigint NOT NULL DEFAULT 0 CHECK (tail >= 0)
);
CREATE TABLE IF NOT EXISTS public.cp_audit_cursor_v1 (
    singleton boolean PRIMARY KEY CHECK (singleton),
    ack bigint NOT NULL DEFAULT 0 CHECK (ack >= 0),
    blocked text NOT NULL DEFAULT '' CHECK (blocked IN ('','gap','rejected')),
    failures integer NOT NULL DEFAULT 0,
    retry_at timestamptz NOT NULL DEFAULT '-infinity'
);
CREATE TABLE IF NOT EXISTS public.cp_audit_journal_v1 (
    seq bigint PRIMARY KEY CHECK (seq > 0),
    event text NOT NULL,
    source_id bigint NOT NULL CHECK (source_id > 0),
    occurred timestamptz NOT NULL,
    observed timestamptz NOT NULL DEFAULT clock_timestamp(),
    project_id bigint NOT NULL,
    success boolean NOT NULL,
    actor_hash text NOT NULL,
    scope_hash text NOT NULL,
    action text NOT NULL
);

-- This is an invoker function. No raw actor names, object names, descriptions,
-- policy snapshots, credential material or HTTP metadata enter the journal.
CREATE OR REPLACE FUNCTION public.cp_audit_capture_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    event_type text;
    source_key bigint;
    at_time timestamptz;
    actor_name text;
    affected text;
    change text := '';
    project_key bigint := 0;
    outcome boolean := true;
    assigned bigint;
BEGIN
    IF TG_TABLE_NAME = 'audit_log_ext' THEN
        event_type := NEW.operation || '_' || NEW.resource_type;
        IF event_type IN ('update_feature','update_organization') THEN RETURN NULL; END IF;
        source_key := NEW.id;
        at_time := NEW.op_time AT TIME ZONE 'UTC';
        actor_name := NEW.username;
        affected := NEW.resource;
        project_key := coalesce(NEW.project_id,0);
        outcome := coalesce(NEW.op_result,false);
    ELSIF TG_TABLE_NAME = 'cp_feature_changes_v1' THEN
        event_type := 'update_feature';
        source_key := NEW.revision;
        at_time := NEW.changed_at;
        actor_name := NEW.actor;
        affected := coalesce(nullif(NEW.target,''),'system');
        change := NEW.operation;
    ELSIF TG_TABLE_NAME = 'cp_org_changes_v1' THEN
        event_type := 'update_organization';
        source_key := NEW.revision;
        at_time := NEW.created_at;
        actor_name := NEW.actor;
        affected := NEW.organization;
        change := NEW.action;
    ELSE
        RAISE EXCEPTION 'Unknown audit source';
    END IF;
    -- Avoid taking the sequence lock for excluded events.
    IF NOT EXISTS (SELECT FROM public.cp_audit_stream_v1 WHERE singleton) THEN
        RAISE EXCEPTION 'Audit stream unavailable';
    END IF;
    UPDATE public.cp_audit_stream_v1 SET tail=tail+1
        WHERE singleton AND event_type=ANY(selected) RETURNING tail INTO assigned;
    IF NOT FOUND THEN RETURN NULL; END IF;
    IF event_type='update_feature' AND change NOT IN
        ('toggle','route','refresh','theme','resetRoutes','links','bindings','run','schedule','cancel','stop','repair')
        OR event_type='update_organization' AND change NOT IN ('save','delete') THEN
        RAISE EXCEPTION 'Unknown audit operation';
    END IF;
    INSERT INTO public.cp_audit_journal_v1
        (seq,event,source_id,occurred,project_id,success,actor_hash,scope_hash,action)
    VALUES (
        assigned,event_type,source_key,coalesce(at_time,clock_timestamp()),project_key,outcome,
        CASE WHEN coalesce(actor_name,'')='' THEN ''
             ELSE encode(sha256(convert_to(actor_name,'UTF8')),'hex') END,
        encode(sha256(convert_to(coalesce(affected,''),'UTF8')),'hex'),change
    );
    RETURN NULL;
END
$$;
