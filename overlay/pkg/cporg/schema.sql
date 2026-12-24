-- SPDX-License-Identifier: Apache-2.0
CREATE TABLE IF NOT EXISTS public.cp_org_changes_v1 (
    revision bigserial PRIMARY KEY,
    actor_id integer NOT NULL,
    actor text NOT NULL,
    organization text NOT NULL,
    action text NOT NULL CHECK (action IN ('save','delete')),
    previous jsonb,
    current_state jsonb,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE IF NOT EXISTS public.cp_orgs_v1 (
    name text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9-]{0,62}$'),
    revision bigint NOT NULL REFERENCES public.cp_org_changes_v1(revision),
    budget_gib bigint NOT NULL CHECK (budget_gib BETWEEN 1 AND 104857600)
);
CREATE TABLE IF NOT EXISTS public.cp_org_projects_v1 (
    project_id integer PRIMARY KEY REFERENCES public.project(project_id),
    organization text NOT NULL REFERENCES public.cp_orgs_v1(name),
    name text NOT NULL UNIQUE,
    quota_gib bigint NOT NULL CHECK (quota_gib BETWEEN 1 AND 1048576)
);
CREATE INDEX IF NOT EXISTS cp_org_project_reference_v1 ON public.cp_org_projects_v1 ((project_id::text));
CREATE INDEX IF NOT EXISTS cp_org_project_owner_v1 ON public.cp_org_projects_v1 (organization);
CREATE TABLE IF NOT EXISTS public.cp_org_members_v1 (
    organization text NOT NULL REFERENCES public.cp_orgs_v1(name),
    user_id integer NOT NULL REFERENCES public.harbor_user(user_id),
    username text NOT NULL,
    role text NOT NULL CHECK (role IN ('admin','developer','guest','limited_guest','none')),
    PRIMARY KEY (organization,user_id),
    UNIQUE (organization,username)
);

CREATE TABLE IF NOT EXISTS public.cp_org_groups_v1 (
    organization text NOT NULL REFERENCES public.cp_orgs_v1(name),
    group_id integer NOT NULL REFERENCES public.user_group(id),
    group_name text NOT NULL,
    group_type smallint NOT NULL CHECK (group_type IN (1,2,3)),
    role text NOT NULL CHECK (role IN ('developer','guest','limited_guest','none')),
    PRIMARY KEY (organization,group_id),
    UNIQUE (organization,group_name)
);
CREATE INDEX IF NOT EXISTS cp_org_group_reference_v1 ON public.cp_org_groups_v1 (group_id);

-- An opt-in belongs to exactly one managed project. The FK also prevents
-- older organization writers from unknowingly removing a live opt-in.
CREATE TABLE IF NOT EXISTS public.cp_org_robots_v1 (
    project_id integer PRIMARY KEY REFERENCES public.cp_org_projects_v1(project_id)
);

-- A separate trigger survives old Core versions reinstalling the v1 guards.
CREATE OR REPLACE FUNCTION public.cp_org_group_guard_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_TABLE_NAME = 'cp_orgs_v1' THEN
        -- Editors must first detach and verify the managed group grants.
        IF EXISTS (SELECT FROM public.cp_org_groups_v1 WHERE organization = OLD.name) THEN
            RAISE EXCEPTION 'organization controls this group roster' USING ERRCODE = '23514', CONSTRAINT = 'cp_org_guard_v1';
        END IF;
    ELSIF EXISTS (SELECT FROM public.cp_org_groups_v1 WHERE group_id = OLD.id)
          AND (TG_OP = 'DELETE' OR NEW.id IS DISTINCT FROM OLD.id
               OR NEW.group_name IS DISTINCT FROM OLD.group_name
               OR NEW.group_type IS DISTINCT FROM OLD.group_type
               OR NEW.ldap_group_dn IS DISTINCT FROM OLD.ldap_group_dn) THEN
        RAISE EXCEPTION 'organization controls this group identity' USING ERRCODE = '23514', CONSTRAINT = 'cp_org_guard_v1';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS cp_org_group_guard_v1 ON public.user_group;
CREATE TRIGGER cp_org_group_guard_v1 BEFORE UPDATE OR DELETE ON public.user_group
FOR EACH ROW EXECUTE FUNCTION public.cp_org_group_guard_v1();
DROP TRIGGER IF EXISTS cp_org_group_guard_v1 ON public.cp_orgs_v1;
CREATE TRIGGER cp_org_group_guard_v1 BEFORE UPDATE OR DELETE ON public.cp_orgs_v1
FOR EACH ROW EXECUTE FUNCTION public.cp_org_group_guard_v1();

-- Both native Harbor APIs and background jobs write these tables. The managing
-- transaction removes the association under locks and reinstates it before
-- commit. There is no session flag that can accidentally leak into the pool.
CREATE OR REPLACE FUNCTION public.cp_org_guard_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    blocked boolean := false;
    allocation bigint;
BEGIN
    CASE TG_TABLE_NAME
    WHEN 'properties' THEN
        IF NEW.k = 'quota_per_project_enable' AND lower(NEW.v) NOT IN ('true','1') THEN
            blocked := EXISTS (SELECT FROM public.cp_org_projects_v1);
        END IF;
    WHEN 'harbor_user' THEN
        IF TG_OP = 'DELETE' OR NEW.deleted OR NOT NEW.sysadmin_flag THEN
            blocked := EXISTS (SELECT FROM public.cp_org_projects_v1 a
                               JOIN public.project p USING(project_id) WHERE p.owner_id = OLD.user_id);
        END IF;
    WHEN 'quota' THEN
        blocked := OLD.reference = 'project' AND EXISTS (
            SELECT FROM public.cp_org_projects_v1 WHERE project_id::text = OLD.reference_id);
    WHEN 'quota_usage' THEN
        IF OLD.reference = 'project' THEN
            SELECT quota_gib * 1073741824 INTO allocation
            FROM public.cp_org_projects_v1 WHERE project_id::text = OLD.reference_id;
            IF FOUND THEN
                -- A reservation can read an old hard limit and a new usage
                -- version in separate queries. Recheck against the allocation.
                blocked := TG_OP = 'DELETE' OR OLD.reference IS DISTINCT FROM NEW.reference
                    OR OLD.reference_id IS DISTINCT FROM NEW.reference_id
                    OR OLD.id IS DISTINCT FROM NEW.id
                    OR (NEW.used->>'storage') IS NULL
                    OR (NEW.used->>'storage')::bigint NOT BETWEEN 0 AND allocation;
            END IF;
        END IF;
    WHEN 'project_metadata' THEN
        IF TG_OP = 'UPDATE' AND OLD.project_id = NEW.project_id AND OLD.name = NEW.name
           AND OLD.value IS NOT DISTINCT FROM NEW.value THEN
            RETURN NEW;
        END IF;
        blocked := EXISTS (SELECT FROM public.cp_org_projects_v1
                            WHERE (OLD.name = 'public' AND project_id = OLD.project_id)
                               OR (NEW.name = 'public' AND project_id = NEW.project_id));
    WHEN 'project' THEN
        IF TG_OP = 'UPDATE' AND OLD.owner_id = NEW.owner_id AND OLD.deleted = NEW.deleted
           AND OLD.name = NEW.name AND OLD.project_id = NEW.project_id
           AND OLD.registry_id IS NOT DISTINCT FROM NEW.registry_id THEN
            RETURN NEW;
        END IF;
        blocked := EXISTS (SELECT FROM public.cp_org_projects_v1 WHERE project_id = OLD.project_id);
    WHEN 'robot' THEN
        -- Harbor creates hidden, short-lived credentials for each scan.
        -- The public robot API always sets visible and a real creator ID.
        IF TG_OP = 'INSERT' AND NOT NEW.visible AND NEW.creator_type = 'local'
           AND NEW.creator_ref = 0 AND NEW.description = 'for scan' AND NEW.duration = -1 THEN
            RETURN NEW;
        END IF;
        -- Allow Harbor's normal project robot lifecycle only with explicit
        -- approval. Never convert a scanner robot or move an identity.
        IF NEW.visible AND (TG_OP = 'INSERT' OR
            (OLD.visible AND NEW.id = OLD.id AND NEW.project_id = OLD.project_id
             AND NEW.name IS NOT DISTINCT FROM OLD.name))
           AND EXISTS (SELECT FROM public.cp_org_robots_v1 WHERE project_id = NEW.project_id) THEN
            RETURN NEW;
        END IF;
        blocked := EXISTS (SELECT FROM public.cp_org_projects_v1
                            WHERE project_id IN (OLD.project_id, NEW.project_id));
    WHEN 'project_member' THEN
        blocked := EXISTS (SELECT FROM public.cp_org_projects_v1
                            WHERE project_id IN (OLD.project_id, NEW.project_id));
    END CASE;
    IF blocked THEN
        RAISE EXCEPTION 'organization controls this project' USING ERRCODE = '23514', CONSTRAINT = 'cp_org_guard_v1';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS cp_org_guard_v1 ON public.project;
CREATE TRIGGER cp_org_guard_v1 BEFORE UPDATE OR DELETE ON public.project
FOR EACH ROW EXECUTE FUNCTION public.cp_org_guard_v1();
DROP TRIGGER IF EXISTS cp_org_guard_v1 ON public.project_metadata;
CREATE TRIGGER cp_org_guard_v1 BEFORE INSERT OR UPDATE OR DELETE ON public.project_metadata
FOR EACH ROW EXECUTE FUNCTION public.cp_org_guard_v1();
DROP TRIGGER IF EXISTS cp_org_guard_v1 ON public.project_member;
CREATE TRIGGER cp_org_guard_v1 BEFORE INSERT OR UPDATE OR DELETE ON public.project_member
FOR EACH ROW EXECUTE FUNCTION public.cp_org_guard_v1();
DROP TRIGGER IF EXISTS cp_org_guard_v1 ON public.robot;
CREATE TRIGGER cp_org_guard_v1 BEFORE INSERT OR UPDATE ON public.robot
FOR EACH ROW EXECUTE FUNCTION public.cp_org_guard_v1();
DROP TRIGGER IF EXISTS cp_org_guard_v1 ON public.quota;
CREATE TRIGGER cp_org_guard_v1 BEFORE UPDATE OR DELETE ON public.quota
FOR EACH ROW EXECUTE FUNCTION public.cp_org_guard_v1();
DROP TRIGGER IF EXISTS cp_org_guard_v1 ON public.quota_usage;
CREATE TRIGGER cp_org_guard_v1 BEFORE UPDATE OR DELETE ON public.quota_usage
FOR EACH ROW EXECUTE FUNCTION public.cp_org_guard_v1();
DROP TRIGGER IF EXISTS cp_org_guard_v1 ON public.harbor_user;
CREATE TRIGGER cp_org_guard_v1 BEFORE UPDATE OF sysadmin_flag,deleted OR DELETE ON public.harbor_user
FOR EACH ROW EXECUTE FUNCTION public.cp_org_guard_v1();
DROP TRIGGER IF EXISTS cp_org_guard_v1 ON public.properties;
CREATE TRIGGER cp_org_guard_v1 BEFORE INSERT OR UPDATE ON public.properties
FOR EACH ROW EXECUTE FUNCTION public.cp_org_guard_v1();

-- A separate FK and triggers remain effective if an older Core recreates
-- cp_org_guard_v1. Older writers cannot detach a protected project.
CREATE TABLE IF NOT EXISTS public.cp_org_policy_v1 (
    project_id integer PRIMARY KEY REFERENCES public.cp_org_projects_v1(project_id),
    original jsonb NOT NULL CHECK (jsonb_typeof(original) = 'object'),
    effective jsonb NOT NULL CHECK (jsonb_typeof(effective) = 'object' AND effective <> '{}'::jsonb)
);

CREATE OR REPLACE FUNCTION public.cp_org_policy_guard_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    blocked boolean;
BEGIN
    IF TG_TABLE_NAME = 'project_metadata' THEN
        IF TG_OP = 'UPDATE' AND OLD.project_id = NEW.project_id AND OLD.name = NEW.name
           AND OLD.value IS NOT DISTINCT FROM NEW.value THEN
            RETURN NEW;
        END IF;
        -- Freeze the scanner selection and exception source as well as the
        -- inherited values. Cover key renames and moves in either direction.
        blocked := EXISTS (
            SELECT FROM public.cp_org_policy_v1 p
            JOIN (VALUES (OLD.project_id,OLD.name), (NEW.project_id,NEW.name)) m(pid,k)
              ON m.pid = p.project_id
            WHERE p.effective ? m.k
               OR (m.k = 'projectScanner' AND p.effective ?| ARRAY['auto_scan','auto_sbom_generation','prevent_vul'])
               OR (m.k = 'reuse_sys_cve_allowlist' AND p.effective ? 'prevent_vul')
        );
    ELSIF TG_TABLE_NAME = 'cve_allowlist' THEN
        IF TG_OP = 'UPDATE' AND OLD.project_id = NEW.project_id
           AND OLD.expires_at IS NOT DISTINCT FROM NEW.expires_at AND OLD.items = NEW.items THEN
            RETURN NEW;
        END IF;
        blocked := EXISTS (SELECT FROM public.cp_org_policy_v1
                            WHERE project_id IN (OLD.project_id,NEW.project_id)
                              AND effective ? 'prevent_vul');
    END IF;
    IF blocked THEN
        RAISE EXCEPTION 'organization controls this security setting' USING ERRCODE = '23514', CONSTRAINT = 'cp_org_guard_v1';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS cp_org_policy_guard_v1 ON public.project_metadata;
CREATE TRIGGER cp_org_policy_guard_v1 BEFORE INSERT OR UPDATE OR DELETE ON public.project_metadata
FOR EACH ROW EXECUTE FUNCTION public.cp_org_policy_guard_v1();
DROP TRIGGER IF EXISTS cp_org_policy_guard_v1 ON public.cve_allowlist;
CREATE TRIGGER cp_org_policy_guard_v1 BEFORE INSERT OR UPDATE OR DELETE ON public.cve_allowlist
FOR EACH ROW EXECUTE FUNCTION public.cp_org_policy_guard_v1();

-- Older writers cannot detach a proxy project by dropping its registry ID.
-- Freeze the routing identity and repository boundaries, preserving health
-- refreshes and credential rotation by Harbor's system administrators.
CREATE TABLE IF NOT EXISTS public.cp_org_proxies_v1 (
    project_id integer PRIMARY KEY REFERENCES public.cp_org_projects_v1(project_id),
    registry_id integer NOT NULL REFERENCES public.registry(id)
);
CREATE INDEX IF NOT EXISTS cp_org_registry_reference_v1 ON public.cp_org_proxies_v1 (registry_id);

CREATE OR REPLACE FUNCTION public.cp_org_proxy_guard_v1() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE
    blocked boolean;
BEGIN
    IF TG_TABLE_NAME = 'registry' THEN
        blocked := (TG_OP = 'DELETE' OR OLD.id IS DISTINCT FROM NEW.id
                     OR OLD.url IS DISTINCT FROM NEW.url
                     OR OLD.type IS DISTINCT FROM NEW.type
                     OR OLD.insecure IS DISTINCT FROM NEW.insecure
                     OR OLD.ca_certificate IS DISTINCT FROM NEW.ca_certificate)
            AND EXISTS (SELECT FROM public.cp_org_proxies_v1 WHERE registry_id = OLD.id);
    ELSE
        IF TG_OP = 'UPDATE' AND OLD.project_id = NEW.project_id AND OLD.name = NEW.name
           AND OLD.value IS NOT DISTINCT FROM NEW.value THEN
            RETURN NEW;
        END IF;
        blocked := EXISTS (
            SELECT FROM public.cp_org_proxies_v1 p
            JOIN (VALUES (OLD.project_id,OLD.name), (NEW.project_id,NEW.name)) m(pid,k)
              ON m.pid = p.project_id
            WHERE m.k IN ('cp_org_proxy_registry_id','proxy_cache_filter_pattern','proxy_cache_filter_kind')
        );
    END IF;
    IF blocked THEN
        RAISE EXCEPTION 'organization controls this proxy' USING ERRCODE = '23514', CONSTRAINT = 'cp_org_guard_v1';
    END IF;
    IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS cp_org_proxy_guard_v1 ON public.registry;
CREATE TRIGGER cp_org_proxy_guard_v1 BEFORE UPDATE OR DELETE ON public.registry
FOR EACH ROW EXECUTE FUNCTION public.cp_org_proxy_guard_v1();
DROP TRIGGER IF EXISTS cp_org_proxy_guard_v1 ON public.project_metadata;
CREATE TRIGGER cp_org_proxy_guard_v1 BEFORE INSERT OR UPDATE OR DELETE ON public.project_metadata
FOR EACH ROW EXECUTE FUNCTION public.cp_org_proxy_guard_v1();
