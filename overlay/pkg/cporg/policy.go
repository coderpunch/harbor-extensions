// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"

	strict "sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/pkg/project/models"
	"github.com/goharbor/harbor/src/pkg/scan/vuln"
)

// Policy contains only mandatory controls. Off means leave the project setting
// alone. On a save, omitting the whole policy preserves the current policy.
type Policy struct {
	AutoScan      bool   `json:"auto_scan,omitempty"`
	AutoSBOM      bool   `json:"auto_sbom_generation,omitempty"`
	RequireCosign bool   `json:"require_cosign,omitempty"`
	BlockSeverity string `json:"block_severity,omitempty"`
}

func (p *Policy) UnmarshalJSON(data []byte) error {
	// A null inside the policy must never silently turn a requirement off.
	type raw Policy
	var fields map[string]any
	problems, err := strict.UnmarshalStrict(data, (*raw)(p))
	if err != nil || len(problems) != 0 || json.Unmarshal(data, &fields) != nil || fields == nil {
		return errors.New("invalid security policy")
	}
	for _, v := range fields {
		if v == nil {
			return errors.New("null policy field")
		}
	}
	return nil
}

// Keep the distinction between a missing project key, SQL NULL, false and
// true. Only managed fields are snapshotted, unrelated edits survive release.
type metadata map[string]*string

func match(a, b *string) bool { return a == b || a != nil && b != nil && *a == *b }

func (p *Policy) effective(base metadata) metadata {
	if p == nil {
		return nil
	}
	m := metadata{}
	enabled := "true"
	if p.AutoScan {
		m[models.ProMetaAutoScan] = &enabled
	}
	if p.AutoSBOM {
		m[models.ProMetaAutoSBOMGen] = &enabled
	}
	if p.RequireCosign {
		m[models.ProMetaEnableContentTrustCosign] = &enabled
	}
	if p.BlockSeverity != "" {
		m[models.ProMetaPreventVul] = &enabled
		threshold := p.BlockSeverity
		// Use Harbor's own flag parsing and severity ordering. An active
		// project rule with an absent or invalid threshold has code 0,
		// so preserve that conservative behavior with the native "none".
		project := models.Project{Metadata: map[string]string{}}
		for key, v := range base {
			if v != nil {
				project.Metadata[key] = *v
			}
		}
		if project.VulPrevented() {
			severity := vuln.ParseSeverityVersion3(project.Severity())
			if severity.Code() < vuln.ParseSeverityVersion3(threshold).Code() {
				threshold = project.Severity()
				if severity.Code() == 0 {
					threshold = "none"
				}
			}
		}
		m[models.ProMetaSeverity] = &threshold
	}
	return m
}

type policyChange struct {
	ProjectID int      `json:"project_id"`
	Original  metadata `json:"original"`
	Effective metadata `json:"effective"`
	Put       metadata `json:"put"`
	Remove    []string `json:"remove"`
}

func planPolicy(id int, live, original, applied metadata, old, next *Policy) (policyChange, error) {
	change := policyChange{ProjectID: id, Put: metadata{}, Remove: []string{}}
	base := maps.Clone(live)
	if (old == nil) != (applied == nil) || (old == nil) != (original == nil) ||
		!maps.EqualFunc(applied, old.effective(original), match) {
		return policyChange{}, errPolicy
	}
	// Only overwrite values still owned by this exact previous policy.
	for key, expected := range applied {
		if value, ok := live[key]; !ok || !match(value, expected) {
			return policyChange{}, errPolicy
		}
		delete(base, key)
	}
	for key, v := range original {
		if _, ok := applied[key]; !ok {
			return policyChange{}, errPolicy
		}
		base[key] = v
	}
	change.Effective = next.effective(base)
	if next != nil {
		change.Original = metadata{}
		for key := range change.Effective {
			if v, exists := base[key]; exists {
				change.Original[key] = v
			}
		}
	}
	// Diff final state, avoiding writes to native rows on role/quota edits.
	maps.Copy(base, change.Effective)
	for key, value := range base {
		if prior, exists := live[key]; !exists || !match(value, prior) {
			change.Put[key] = value
		}
	}
	for key := range live {
		if _, exists := base[key]; !exists {
			change.Remove = append(change.Remove, key)
		}
	}
	return change, nil
}

// preparePolicies runs after eligibility and revision checks in the same
// transaction as project membership and quotas. The caller holds the table
// locks for all native metadata throughout this operation.
func preparePolicies(ctx context.Context, tx *sql.Tx, old, next *Organization) ([]policyChange, error) {
	previous, future := map[int]*Policy{}, map[int]*Policy{}
	ids := []int{}
	if old != nil && old.Policy != nil {
		for _, p := range old.Projects {
			previous[p.ProjectID] = old.Policy
			ids = append(ids, p.ProjectID)
		}
	}
	if next != nil && next.Policy != nil {
		for _, p := range next.Projects {
			future[p.ProjectID] = next.Policy
			if previous[p.ProjectID] == nil {
				ids = append(ids, p.ProjectID)
			}
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}
	if _, err := tx.ExecContext(ctx, `LOCK TABLE public.cve_allowlist IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return nil, err
	}
	keys, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
        SELECT p.project_id,q.original,q.effective,coalesce((
            SELECT jsonb_object_agg(name,value) FROM public.project_metadata m
            WHERE m.project_id=p.project_id AND name IN
              ('prevent_vul','severity','auto_scan','auto_sbom_generation','enable_content_trust_cosign')
        ),'{}'::jsonb)
        FROM public.project p LEFT JOIN public.cp_org_policy_v1 q USING(project_id)
        WHERE p.project_id IN (SELECT value::integer FROM jsonb_array_elements_text($1::jsonb))`, string(keys))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	changes := make([]policyChange, 0, len(ids))
	for rows.Next() {
		var id int
		var before, expected, current []byte
		if err := rows.Scan(&id, &before, &expected, &current); err != nil {
			return nil, err
		}
		var original, applied, live metadata
		if json.Unmarshal(current, &live) != nil || live == nil ||
			before != nil && json.Unmarshal(before, &original) != nil ||
			expected != nil && json.Unmarshal(expected, &applied) != nil {
			return nil, errPolicy
		}
		change, err := planPolicy(id, live, original, applied, previous[id], future[id])
		if err != nil {
			return nil, err
		}
		changes = append(changes, change)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(changes) != len(ids) {
		return nil, errProject
	}
	if len(previous) > 0 {
		if err := checked(ctx, tx, len(previous), errPolicy, `
            DELETE FROM public.cp_org_policy_v1 p USING public.cp_org_projects_v1 a
            WHERE a.organization=$1 AND p.project_id=a.project_id`, old.Name); err != nil {
			return nil, err
		}
	}
	return changes, nil
}

func writePolicies(ctx context.Context, tx *sql.Tx, changes []policyChange) error {
	if len(changes) == 0 {
		return nil
	}
	payload, err := json.Marshal(changes)
	if err != nil {
		return err
	}
	const plan = `jsonb_to_recordset($1::jsonb) AS c(project_id int, original jsonb, effective jsonb, put jsonb, remove jsonb)`
	for _, query := range []string{
		`DELETE FROM public.project_metadata m USING ` + plan + `
         WHERE m.project_id=c.project_id AND c.remove ? m.name`,
		`INSERT INTO public.project_metadata(project_id,name,value)
         SELECT c.project_id,k.key,k.value FROM ` + plan + `,jsonb_each_text(c.put) k
         ON CONFLICT(project_id,name) DO UPDATE SET value=excluded.value`,
		`INSERT INTO public.cp_org_policy_v1(project_id,original,effective)
         SELECT c.project_id,c.original,c.effective FROM ` + plan + ` WHERE c.effective IS NOT NULL`,
	} {
		if _, err := tx.ExecContext(ctx, query, string(payload)); err != nil {
			return err
		}
	}
	return nil
}
