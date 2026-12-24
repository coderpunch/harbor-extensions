// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/sha256"
	"fmt"
	"sort"
)

// Route identifies an operator-approved configuration without exposing URLs,
// credentials or filesystem locations to the administration interface.
type Route struct {
	Key, Format, Project string
	RefreshSeconds       int
}

func (repo repository) routeKey() string {
	var source, assets string
	if repo.Upstream != nil {
		source, assets = repo.Upstream.URL, repo.Upstream.AssetsURL
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s", repo.ID, repo.Project, repo.Format, repo.Storage, repo.URL, source, assets))))
}

// Routes lists all configured package routes, including disabled ones.
func Routes() []Route {
	routes := make([]Route, 0, len(configured))
	for _, repo := range configured {
		r := Route{Key: repo.routeKey(), Format: repo.Format, Project: repo.Project}
		if repo.Upstream != nil {
			r.RefreshSeconds = repo.Upstream.Refresh
		}
		routes = append(routes, r)
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i].Key < routes[j].Key })
	return routes
}

type disabledRoutesKey struct{}

// WithDisabledRoutes applies the administrator's deny list to this request.
// The caller must not mutate the map while it is in use.
func WithDisabledRoutes(ctx context.Context, blocked map[string]bool) context.Context {
	return context.WithValue(ctx, disabledRoutesKey{}, blocked)
}

func (repo repository) disabled(ctx context.Context) bool {
	blocked, _ := ctx.Value(disabledRoutesKey{}).(map[string]bool)
	return len(blocked) > 0 && blocked[repo.routeKey()]
}

type refreshSecondsKey struct{}

// WithRefreshSeconds applies optional admin overrides for configured caches.
func WithRefreshSeconds(ctx context.Context, seconds map[string]int) context.Context {
	return context.WithValue(ctx, refreshSecondsKey{}, seconds)
}

func (repo repository) refreshSeconds(ctx context.Context) int {
	seconds, _ := ctx.Value(refreshSecondsKey{}).(map[string]int)
	if len(seconds) > 0 {
		v := seconds[repo.routeKey()]
		if v >= 60 && v <= 86400 {
			return v
		}
	}
	return repo.Upstream.Refresh
}
