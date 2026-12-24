// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"context"
	"database/sql"
	"encoding/json"
)

const groups = "jsonb_to_recordset($1::jsonb) AS g(group_id int, group_name text, group_type smallint, role text)"

// Users and groups have independent ID spaces. Keep the entity type in every
// comparison, including during revocation of one of two equal numeric IDs.
type projectGrant struct {
	EntityID int    `json:"entity_id"`
	Type     string `json:"entity_type"`
	Role     int    `json:"role"`
}

func (o Organization) grants() []projectGrant {
	result := make([]projectGrant, 0, len(o.Members)+len(o.Groups))
	for _, m := range o.Members {
		if role := roles[m.Role]; role != 0 {
			result = append(result, projectGrant{m.UserID, "u", role})
		}
	}
	for _, g := range o.Groups {
		if role := roles[g.Role]; role != 0 {
			result = append(result, projectGrant{g.GroupID, "g", role})
		}
	}
	return result
}

func attachGroups(ctx context.Context, tx *sql.Tx, o Organization) error {
	if len(o.Groups) == 0 {
		return nil
	}
	data, err := json.Marshal(o.Groups)
	if err != nil {
		return err
	}
	// Never create groups on the caller's behalf. An existing group identity
	// is pinned by its source, name and ID, including when its role is none.
	return checked(ctx, tx, len(o.Groups), errGroup, `
		INSERT INTO public.cp_org_groups_v1(organization,group_id,group_name,group_type,role)
		SELECT $2,g.group_id,g.group_name,g.group_type,g.role FROM `+groups+`
		JOIN public.user_group ug ON ug.id=g.group_id AND ug.group_name=g.group_name
			AND ug.group_type=g.group_type FOR SHARE OF ug`, string(data), o.Name)
}

func detachGroups(ctx context.Context, tx *sql.Tx, o Organization) error {
	if len(o.Groups) == 0 {
		return nil
	}
	data, err := json.Marshal(o.Groups)
	if err != nil {
		return err
	}
	return checked(ctx, tx, len(o.Groups), errDrift, `
		DELETE FROM public.cp_org_groups_v1 a USING `+groups+`
		WHERE a.organization=$2 AND a.group_id=g.group_id AND a.group_name=g.group_name
			AND a.group_type=g.group_type AND a.role=g.role`, string(data), o.Name)
}

func attachRobots(ctx context.Context, tx *sql.Tx, data string) error {
	_, err := tx.ExecContext(ctx, `
		INSERT INTO public.cp_org_robots_v1(project_id)
		SELECT p.project_id FROM `+projects+` WHERE p.allow_project_robots`, data)
	return err
}

// Never automatically delete native accounts or release a project containing
// live project credentials. Disabled and expired robots must also be removed.
func detachRobots(ctx context.Context, tx *sql.Tx, o Organization, old, keep string) error {
	enabled := 0
	for _, p := range o.Projects {
		if p.allowsRobots() {
			enabled++
		}
	}
	var blocked bool
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT FROM `+projects+`
			JOIN public.robot r ON r.project_id=p.project_id AND r.visible
			WHERE NOT EXISTS (SELECT FROM jsonb_to_recordset($2::jsonb)
				AS k(project_id int,allow_project_robots boolean)
				WHERE k.project_id=p.project_id AND k.allow_project_robots))`,
		old, keep).Scan(&blocked); err != nil {
		return err
	}
	if blocked {
		return errRobots
	}
	return checked(ctx, tx, enabled, errDrift, `
		DELETE FROM public.cp_org_robots_v1 a USING `+projects+`
		WHERE a.project_id=p.project_id AND p.allow_project_robots`, old)
}
