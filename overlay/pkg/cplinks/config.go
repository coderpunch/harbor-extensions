// SPDX-License-Identifier: Apache-2.0

// Package cplinks adds read-only, repository-scoped linked project grants to
// Harbor's signed registry tokens. It never adds child registry scopes.
package cplinks

import (
	"context"
	"errors"
	"io"
	"log"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/docker/distribution/registry/auth/token"
	strict "sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/common/rbac"
	rbacproject "github.com/goharbor/harbor/src/common/rbac/project"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/pkg/project/models"
)

type configuration struct {
	Projects map[string][]string `json:"projects"`
}

var config configuration

func init() {
	path, ok := os.LookupEnv("HARBOR_LINKED_PROJECTS_CONFIG")
	if !ok {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		log.Fatal("cannot open linked projects configuration")
	}
	defer f.Close()
	config, err = readConfig(f)
	if err != nil {
		log.Fatal(err)
	}
}

func readConfig(r io.Reader) (configuration, error) {
	var cfg configuration
	invalid := errors.New("invalid linked projects configuration")
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) > limit {
		return configuration{}, invalid
	}
	if issues, err := strict.UnmarshalStrict(data, &cfg); err != nil || len(issues) > 0 || len(cfg.Projects) == 0 {
		return configuration{}, invalid
	}
	name := regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	valid := func(n string) bool { return len(n) <= 255 && name.MatchString(n) }
	for from, to := range cfg.Projects {
		if !valid(from) || len(to) == 0 || len(to) > 16 {
			return configuration{}, invalid
		}
		for i, n := range to {
			if !valid(n) || n == from || slices.Contains(to[:i], n) {
				return configuration{}, invalid
			}
		}
	}
	return cfg, nil
}

// Enabled returns whether this installation has a link configuration.
func Enabled() bool { return len(config.Projects) != 0 }

func hosted(ctx context.Context, name string) (*models.Project, error) {
	p, err := project.Ctl.GetByName(ctx, name)
	if err != nil {
		return nil, err
	}
	if p == nil || p.Name != name || p.ProjectID <= 0 || p.Deleted || p.IsProxy() {
		return nil, errors.New("invalid hosted project")
	}
	return p, nil
}

// Grants is called after Harbor filters the requested resources through RBAC.
// The first ID pins the source. Subsequent IDs pin allowed targets, so a
// project deleted and recreated with the same name never inherits a link.
func Grants(ctx context.Context, access []*token.ResourceActions) map[string][]int64 {
	sec, ok := security.FromContext(ctx)
	if !Enabled() || !ok || !sec.IsAuthenticated() {
		return nil
	}
	var grants map[string][]int64
	for _, a := range access {
		if a == nil || a.Type != "repository" || !slices.Contains(a.Actions, "pull") {
			continue
		}
		source, rest, ok := strings.Cut(a.Name, "/")
		targets := config.Projects[source]
		if !ok || rest == "" || len(targets) == 0 {
			continue
		}
		p, err := hosted(ctx, source)
		if err != nil {
			continue
		}
		canPull := func(id int64) bool {
			return sec.Can(ctx, rbac.ActionPull, rbacproject.NewNamespace(id).Resource(rbac.ResourceRepository))
		}
		if !canPull(p.ProjectID) {
			continue
		}
		ids := []int64{p.ProjectID}
		for _, target := range targets {
			dest, err := hosted(ctx, target)
			if err != nil {
				// An unknown higher-ranked project must not silently select a lower one.
				ids = nil
				break
			}
			if canPull(dest.ProjectID) {
				ids = append(ids, dest.ProjectID)
			}
		}
		if len(ids) > 1 {
			if grants == nil {
				grants = map[string][]int64{}
			}
			grants[a.Name] = ids
		}
	}
	return grants
}

type scoped struct {
	security.Context
	grants map[string][]int64
}

// Bind attaches verified link grants without changing any standard Can result.
func Bind(sec security.Context, grants map[string][]int64) security.Context {
	if !Enabled() || len(grants) == 0 {
		return sec
	}
	return &scoped{sec, grants}
}

// Repository binds a registry path to the project ID authorized by the token.
type Repository struct {
	Name      string
	ProjectID int64
}

// Repositories returns the requested repository and its authorized direct
// targets in configuration order. The caller must already have passed v2auth.
func Repositories(ctx context.Context, repo string) ([]Repository, error) {
	sec, _ := security.FromContext(ctx)
	bound, ok := sec.(*scoped)
	if !ok || !bound.IsAuthenticated() {
		return nil, nil
	}
	ids := bound.grants[repo]
	source, suffix, ok := strings.Cut(repo, "/")
	targets := config.Projects[source]
	if !ok || len(targets) == 0 || len(ids) < 2 {
		return nil, nil
	}
	parent, err := hosted(ctx, source)
	if err != nil {
		return nil, err
	}
	if parent.ProjectID != ids[0] {
		return nil, nil
	}
	repos := []Repository{{Name: repo, ProjectID: ids[0]}}
	for _, name := range targets {
		dest, err := hosted(ctx, name)
		if err != nil {
			return nil, err
		}
		if slices.Contains(ids[1:], dest.ProjectID) {
			repos = append(repos, Repository{Name: name + "/" + suffix, ProjectID: dest.ProjectID})
		}
	}
	if len(repos) < 2 {
		return nil, nil
	}
	return repos, nil
}

// PullOnly checks the originally requested scopes, before Harbor replaces
// their actions with the caller's permissions. Upload and mount probes must
// never see a layer that is absent from the destination repository.
func PullOnly(access []*token.ResourceActions) bool {
	if !Enabled() || len(access) == 0 || len(access) > 16 {
		return false
	}
	for _, a := range access {
		if a == nil || a.Type != "repository" || len(a.Actions) != 1 || a.Actions[0] != "pull" {
			return false
		}
	}
	return true
}
