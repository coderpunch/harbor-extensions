// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"context"
	"slices"

	"github.com/distribution/distribution/v3/registry/auth/token"
)

type systemExchangeKey struct{}

// WithSystemExchange marks only a verified system robot on the registry
// token endpoint. Ordinary Harbor robots and project bindings are unchanged.
func WithSystemExchange(ctx context.Context) context.Context {
	return context.WithValue(ctx, systemExchangeKey{}, true)
}

func SystemExchange(ctx context.Context) bool {
	return ctx.Value(systemExchangeKey{}) == true
}

// LimitSystemScopes intersects each repository's live Harbor grants with the
// corresponding requested actions. Never combine rights across repositories
// or issue Harbor's internal scanner-pull capability to a workload.
func LimitSystemScopes(granted, requested []*token.ResourceActions) {
	for i, grant := range granted {
		if grant == nil {
			continue
		}
		if i >= len(requested) || requested[i] == nil || grant.Type != "repository" ||
			grant.Type != requested[i].Type || grant.Name != requested[i].Name {
			grant.Actions = []string{}
			continue
		}
		grant.Actions = slices.DeleteFunc(grant.Actions, func(action string) bool {
			switch action {
			case "pull", "push", "delete":
				return !slices.Contains(requested[i].Actions, action)
			default:
				return true
			}
		})
	}
}
