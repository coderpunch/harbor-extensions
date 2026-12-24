// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"context"
	"regexp"
	"sort"
	"strconv"

	"github.com/goharbor/harbor/src/pkg/cppackages"
)

// Only project names, formats and cache timing are visible to admins.
// Repository URLs, credentials and upstream configuration remain mounted.
type packageRoute struct {
	Key                   string `json:"key"`
	Format                string `json:"format"`
	Project               string `json:"project"`
	Enabled               bool   `json:"enabled"`
	RefreshSeconds        int    `json:"refreshSeconds"`
	DefaultRefreshSeconds int    `json:"defaultRefreshSeconds"`
}

var routeKey = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s snapshot) routes(configured []cppackages.Route) []packageRoute {
	routes := make([]packageRoute, 0, len(configured))
	for _, r := range configured {
		refresh := r.RefreshSeconds
		if override := s.RefreshSeconds[r.Key]; refresh > 0 && override > 0 {
			refresh = override
		}
		routes = append(routes, packageRoute{r.Key, r.Format, r.Project, !s.DisabledRoutes[r.Key], refresh, r.RefreshSeconds})
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Project == routes[j].Project {
			return routes[i].Format < routes[j].Format
		}
		return routes[i].Project < routes[j].Project
	})
	return routes
}

// Include retired routes. Their overrides remain in PostgreSQL in case
// an operator remounts the same route or rolls back a deployment.
func (s snapshot) routeOverrides() int {
	count := len(s.DisabledRoutes)
	for key := range s.RefreshSeconds {
		if !s.DisabledRoutes[key] {
			count++
		}
	}
	return count
}

func validRefresh(seconds int) bool {
	return seconds >= 60 && seconds <= 86400
}

// Only the deployment can add a route. Enabling a route does not override a
// global pause or project permissions, and changing cache freshness never
// enables proxying for a local repository.
func (s *snapshot) setRoute(configured []cppackages.Route, c change) error {
	for _, route := range configured {
		if route.Key != c.Key {
			continue
		}
		if c.Action == "refresh" {
			if route.RefreshSeconds == 0 {
				return invalid
			}
			if *c.RefreshSeconds == 0 {
				delete(s.RefreshSeconds, c.Key)
			} else {
				if s.RefreshSeconds == nil {
					s.RefreshSeconds = map[string]int{}
				}
				s.RefreshSeconds[c.Key] = *c.RefreshSeconds
			}
		} else if *c.Enabled {
			delete(s.DisabledRoutes, c.Key)
		} else {
			if s.DisabledRoutes == nil {
				s.DisabledRoutes = map[string]bool{}
			}
			s.DisabledRoutes[c.Key] = true
		}
		return nil
	}
	return invalid
}

func (s snapshot) bindRoutes(ctx context.Context) (context.Context, error) {
	if len(s.DisabledRoutes) > 0 {
		for key, disabled := range s.DisabledRoutes {
			if !disabled || !routeKey.MatchString(key) {
				return nil, invalid
			}
		}
		ctx = cppackages.WithDisabledRoutes(ctx, s.DisabledRoutes)
	}
	if len(s.RefreshSeconds) > 0 {
		for key, seconds := range s.RefreshSeconds {
			if !validRefresh(seconds) || !routeKey.MatchString(key) {
				return nil, invalid
			}
		}
		ctx = cppackages.WithRefreshSeconds(ctx, s.RefreshSeconds)
	}
	return ctx, nil
}

func (c change) routeTarget(configured []cppackages.Route) string {
	for _, route := range configured {
		if route.Key == c.Key {
			target := route.Format + "/" + route.Project
			if c.Action == "refresh" {
				if *c.RefreshSeconds == 0 {
					return target + "=default"
				}
				return target + "=" + strconv.Itoa(*c.RefreshSeconds) + "s"
			}
			return target
		}
	}
	return c.Key
}
