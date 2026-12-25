// SPDX-License-Identifier: Apache-2.0

package cptransfer

import (
	"context"
	"errors"
	"net/http"
	"strings"

	strict "sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/jobservice/job"
	"github.com/goharbor/harbor/src/jobservice/period"
)

// Policies reads a full inventory from the authenticated scheduler, separately
// from expirable job statistics. A 404 on older servers fails closed too.
func Policies(ctx context.Context) (map[string]period.TransferPolicy, error) {
	raw, err := rawCall(ctx, http.MethodGet, "/cp-transfer/policies", nil, http.StatusOK)
	if err != nil {
		return nil, errJobService
	}
	var set period.TransferInventory
	if problems, err := strict.UnmarshalStrict(raw, &set); err != nil || len(problems) != 0 || !set.Complete || set.Policies == nil {
		return nil, errJobService
	}
	rows := map[string]period.TransferPolicy{}
	ids := map[string]bool{}
	for _, p := range set.Policies {
		if !p.Valid() || ids[p.ID] || rows[p.Profile].ID != "" {
			return nil, errJobService
		}
		ids[p.ID] = true
		rows[p.Profile] = p
	}
	return rows, nil
}

// Schedule reattaches an exact policy if the response to an earlier launch
// was lost. A recovered policy is never included in DB rollback compensation.
func Schedule(ctx context.Context, name, cron, reviewed string) (id string, created bool, err error) {
	cron = strings.Join(strings.Fields(cron), " ")
	if cron == "" {
		return "", false, errCron
	}
	mounted, err := lookup(name)
	if err != nil {
		return "", false, err
	}
	if mounted.fingerprint() != reviewed {
		return "", false, ErrChanged
	}
	policies, err := Policies(ctx)
	if err != nil {
		return "", false, err
	}
	adopt := func(p period.TransferPolicy) (string, bool, error) {
		if p.Fingerprint != reviewed || p.Cron != cron {
			return "", false, ErrChanged
		}
		return p.ID, false, nil
	}
	if p, ok := policies[name]; ok {
		return adopt(p)
	}
	id, err = Submit(ctx, name, cron, reviewed)
	if err == nil {
		return id, true, nil
	}
	// The request could have committed before a connection failure. Observe
	// the scheduler once. Never POST a second launch in this transaction.
	if errors.Is(err, errJobService) && ctx.Err() == nil {
		if current, e := Policies(ctx); e == nil {
			if p, ok := current[name]; ok {
				return adopt(p)
			}
		}
	}
	return "", false, err
}

// RetireSchedule requires an exact profile and policy ID. The native scheduler
// can remove a policy by its own ID even when the job tracker was lost.
func RetireSchedule(ctx context.Context, name, id, cron string, repair, untracked bool) error {
	if !validName.MatchString(name) || !validID.MatchString(id) || strings.Contains(id, "@") {
		return ErrChanged
	}
	status, err := Status(ctx, id)
	if err != nil && !(repair && errors.Is(err, ErrMissing)) {
		return errJobService
	}
	if status != nil && (!status.periodic || status.Profile != name || (cron != "" && status.Cron != cron)) {
		return ErrChanged
	}
	policies, err := Policies(ctx)
	if err != nil {
		return err
	}
	p, live := policies[name]
	for _, row := range policies {
		if row.ID == id && row.Profile != name {
			return ErrChanged
		}
	}
	if !live {
		// No stored handle means there is nothing to clear. An absent policy
		// with no handle could be a stale or fabricated request.
		if !repair || untracked {
			return ErrChanged
		}
		return nil
	}
	if p.ID != id || (cron != "" && p.Cron != cron) || (status != nil && (status.Cron != p.Cron || status.fingerprint != p.Fingerprint)) {
		return ErrChanged
	}
	if repair && !untracked && status != nil && status.Status != "Stopped" {
		return ErrChanged
	}
	if _, err := call(ctx, http.MethodPost, "/"+id, job.ActionRequest{Action: string(job.StopCommand)}, http.StatusNoContent); err != nil {
		return err
	}
	after, err := Policies(ctx)
	if err != nil {
		return err
	}
	for _, row := range after {
		if row.ID == id || row.Profile == name {
			return errJobService
		}
	}
	return nil
}
