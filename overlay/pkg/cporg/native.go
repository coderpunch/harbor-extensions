// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"context"
	"database/sql"
	"encoding/json"
)

// JSON recordsets keep the number of round trips independent of the size of
// the project/member cross product. IDs and role mappings are checked in Go.
const projects = "jsonb_to_recordset($1::jsonb) AS p(project_id int, name text, quota_gib bigint, allow_project_robots boolean, proxy_registry_id int)"
const members = "jsonb_to_recordset($1::jsonb) AS m(user_id int, username text, role text)"

func checked(ctx context.Context, tx *sql.Tx, expected int, conflict error, query string, args ...any) error {
	result, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != int64(expected) {
		return conflict
	}
	return nil
}

func detach(ctx context.Context, tx *sql.Tx, o Organization, next *Organization) error {
	ps, err := json.Marshal(o.Projects)
	if err != nil {
		return err
	}
	ms, err := json.Marshal(o.Members)
	if err != nil {
		return err
	}
	expected := o.grants()
	grants, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	nextProjects, nextGrants := []Project{}, []projectGrant{}
	if next != nil {
		nextProjects, nextGrants = next.Projects, next.grants()
	}
	keepProjects, err := json.Marshal(nextProjects)
	if err != nil {
		return err
	}
	keepGrants, err := json.Marshal(nextGrants)
	if err != nil {
		return err
	}
	if err := detachProxies(ctx, tx, o, string(ps)); err != nil {
		return err
	}
	if err := detachRobots(ctx, tx, o, string(ps), string(keepProjects)); err != nil {
		return err
	}
	if err := detachGroups(ctx, tx, o); err != nil {
		return err
	}

	// Never overwrite an unrelated native grant or remove a changed one.
	if err := checked(ctx, tx, len(o.Projects), errDrift, `
		DELETE FROM public.cp_org_projects_v1 a
		USING `+projects+`, public.quota q
		WHERE a.organization=$2 AND a.project_id=p.project_id AND a.name=p.name
		  AND a.quota_gib=p.quota_gib AND q.reference='project'
		  AND q.reference_id=p.project_id::text AND (q.hard->>'storage')::bigint=p.quota_gib*1073741824`,
		string(ps), o.Name); err != nil {
		return err
	}
	var total, matched int
	err = tx.QueryRowContext(ctx, `
		SELECT count(*),count(*) FILTER (WHERE pm.role=g.role)
		FROM `+projects+`
		JOIN public.project h ON h.project_id=p.project_id
		JOIN public.project_member pm ON pm.project_id=h.project_id
		LEFT JOIN jsonb_to_recordset($2::jsonb) AS g(entity_id int,entity_type text,role int)
			ON g.entity_id=pm.entity_id AND g.entity_type=pm.entity_type
		WHERE pm.entity_type<>'u' OR pm.entity_id<>h.owner_id`, string(ps), string(grants)).Scan(&total, &matched)
	if err != nil {
		return err
	}
	if total != len(o.Projects)*len(expected) || matched != total {
		return errDrift
	}

	// Keep native membership IDs and creation times on continuing grants.
	if _, err = tx.ExecContext(ctx, `
		DELETE FROM public.project_member pm
		USING `+projects+`,jsonb_to_recordset($2::jsonb) AS g(entity_id int,entity_type text)
		WHERE pm.project_id=p.project_id AND pm.entity_type=g.entity_type AND pm.entity_id=g.entity_id
		  AND (pm.project_id NOT IN (SELECT project_id FROM jsonb_to_recordset($3::jsonb) AS kp(project_id int))
		       OR NOT EXISTS (SELECT FROM jsonb_to_recordset($4::jsonb) AS kg(entity_id int,entity_type text)
		                      WHERE kg.entity_type=pm.entity_type AND kg.entity_id=pm.entity_id))`,
		string(ps), string(grants), string(keepProjects), string(keepGrants)); err != nil {
		return err
	}
	return checked(ctx, tx, len(o.Members), errDrift, `
		DELETE FROM public.cp_org_members_v1 a USING `+members+`
		WHERE a.organization=$2 AND a.user_id=m.user_id AND a.username=m.username AND a.role=m.role`, string(ms), o.Name)
}

func attach(ctx context.Context, tx *sql.Tx, o Organization, previous *Organization) error {
	old := []Project{}
	if previous != nil {
		old = previous.Projects
	}
	managed, err := json.Marshal(old)
	if err != nil {
		return err
	}
	ps, err := json.Marshal(o.Projects)
	if err != nil {
		return err
	}
	ms, err := json.Marshal(o.Members)
	if err != nil {
		return err
	}
	grants, err := json.Marshal(o.grants())
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO public.cp_orgs_v1(name,revision,budget_gib) VALUES($1,$2::text::bigint,$3)
		ON CONFLICT(name) DO UPDATE SET revision=excluded.revision,budget_gib=excluded.budget_gib`,
		o.Name, o.Revision, o.BudgetGiB); err != nil {
		return err
	}
	// Validate and lock each approved account until the grants commit.
	if err := checked(ctx, tx, len(o.Members), errAccount, `
		INSERT INTO public.cp_org_members_v1(organization,user_id,username,role)
		SELECT $2,m.user_id,m.username,m.role FROM `+members+`
		JOIN public.harbor_user u ON u.user_id=m.user_id AND u.username=m.username
		WHERE NOT u.deleted AND NOT u.sysadmin_flag FOR SHARE OF u`, string(ms), o.Name); err != nil {
		return err
	}

	if err := attachGroups(ctx, tx, o); err != nil {
		return err
	}

	var eligible int
	err = tx.QueryRowContext(ctx, `
		SELECT count(*) FROM (
			SELECT p.project_id FROM `+projects+`
			JOIN public.project h ON h.project_id=p.project_id AND h.name=p.name
			JOIN public.harbor_user u ON u.user_id=h.owner_id AND u.sysadmin_flag AND NOT u.deleted
			JOIN public.project_metadata md ON md.project_id=h.project_id AND md.name='public' AND md.value='false'
			WHERE NOT h.deleted AND coalesce(h.registry_id,0)=coalesce(p.proxy_registry_id,0)
			AND NOT EXISTS (SELECT FROM public.properties WHERE k='quota_per_project_enable' AND lower(v) NOT IN ('true','1'))
			AND NOT EXISTS (SELECT FROM public.cp_org_projects_v1 a WHERE a.project_id=h.project_id)
			AND NOT EXISTS (SELECT FROM public.robot r WHERE r.project_id=h.project_id
			                 AND (r.visible AND p.allow_project_robots) IS NOT TRUE
			                 AND (NOT r.visible AND r.creator_type='local' AND r.creator_ref=0
			                      AND r.description='for scan' AND r.duration=-1) IS NOT TRUE)
			AND NOT EXISTS (SELECT FROM public.project_member pm WHERE pm.project_id=h.project_id
			                AND (pm.entity_type<>'u' OR pm.entity_id<>h.owner_id OR pm.role<>1)
			                AND NOT EXISTS (SELECT FROM jsonb_to_recordset($3::jsonb)
			                    AS g(entity_id int,entity_type text,role int)
			                    WHERE pm.entity_type='g' AND g.entity_type='g'
			                    AND g.entity_id=pm.entity_id AND g.role=pm.role)
			                AND h.project_id NOT IN
			                    (SELECT project_id FROM jsonb_to_recordset($2::jsonb) AS prev(project_id int)))
			FOR SHARE OF u
		) eligible`, string(ps), string(managed), string(grants)).Scan(&eligible)
	if err != nil {
		return err
	}
	if eligible != len(o.Projects) {
		return errProject
	}

	// Serialize against native reservations and invalidate stale optimistic
	// writes to both halves of Harbor's quota. Preserve unrelated resources.
	if err := checked(ctx, tx, len(o.Projects), errUsage, `
		UPDATE public.quota_usage u SET version=u.version+1
		FROM `+projects+`,public.quota q
		WHERE q.reference='project' AND q.reference_id=p.project_id::text AND q.hard ? 'storage'
		AND u.id=q.id AND u.reference=q.reference AND u.reference_id=q.reference_id
		AND (u.used->>'storage')::bigint BETWEEN 0 AND p.quota_gib*1073741824`, string(ps)); err != nil {
		return err
	}
	if err := checked(ctx, tx, len(o.Projects), errUsage, `
		UPDATE public.quota q SET version=q.version+1,update_time=now(),
		    hard=jsonb_set(q.hard,'{storage}',to_jsonb(p.quota_gib*1073741824))
		FROM `+projects+` WHERE q.reference='project' AND q.reference_id=p.project_id::text`,
		string(ps)); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO public.project_member(project_id,entity_id,entity_type,role)
		SELECT p.project_id,g.entity_id,g.entity_type,g.role
		FROM `+projects+`,jsonb_to_recordset($2::jsonb) AS g(entity_id int, entity_type text, role int)
		ON CONFLICT(project_id,entity_id,entity_type) DO UPDATE SET role=excluded.role
		WHERE project_member.role<>excluded.role`, string(ps), string(grants)); err != nil {
		return err
	}
	if err := checked(ctx, tx, len(o.Projects), errProject, `
		INSERT INTO public.cp_org_projects_v1(organization,project_id,name,quota_gib)
		SELECT $2,p.project_id,p.name,p.quota_gib FROM `+projects, string(ps), o.Name); err != nil {
		return err
	}
	if err := attachProxies(ctx, tx, o, string(ps)); err != nil {
		return err
	}
	return attachRobots(ctx, tx, string(ps))
}
