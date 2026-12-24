// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"context"
	"time"
)

type entry struct {
	Revision string    `json:"revision"`
	Actor    string    `json:"actor"`
	Action   string    `json:"action"`
	Target   string    `json:"target"`
	At       time.Time `json:"at"`
}

// Limit the admin-only journal to the revision shown, even if another
// replica has already accepted a newer write. The original schema permitted
// insert-only roles. Return null if the journal is unavailable so a successful
// write is never mistaken for a failed one.
func (r *repository) history(ctx context.Context, revision string) []entry {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := r.db.QueryContext(ctx, `SELECT revision, actor, operation, target, changed_at
		FROM public.cp_feature_changes_v1 WHERE revision <= $1 ORDER BY revision DESC LIMIT 50`, revision)
	if err != nil {
		return nil
	}
	defer rows.Close()
	result := []entry{}
	for rows.Next() {
		var e entry
		if rows.Scan(&e.Revision, &e.Actor, &e.Action, &e.Target, &e.At) != nil {
			return nil
		}
		e.At = e.At.UTC()
		result = append(result, e)
	}
	if rows.Err() != nil {
		return nil
	}
	return result
}
