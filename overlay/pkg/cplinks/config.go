// SPDX-License-Identifier: Apache-2.0

// Package cplinks adds read-only, repository-scoped linked project grants to
// Harbor's signed registry tokens. It never adds child registry scopes.
package cplinks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/distribution/distribution/v3/registry/auth/token"
	strict "sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/common/rbac"
	rbacproject "github.com/goharbor/harbor/src/common/rbac/project"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/lib/pattern"
	"github.com/goharbor/harbor/src/pkg/project/models"
)

type configuration struct {
	Projects map[string][]string `json:"projects"`
}

var config configuration
var projectName = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)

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
	if issues, err := strict.UnmarshalStrict(data, &cfg); err != nil || len(issues) > 0 || cfg.Projects == nil {
		return configuration{}, invalid
	}
	valid := func(n string) bool { return len(n) <= 255 && projectName.MatchString(n) }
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
	// Count shared branches once per incoming path and stop before descent.
	for root := range cfg.Projects {
		edges := 0
		var validPath func(string, []string) bool
		validPath = func(name string, ancestors []string) bool {
			if len(ancestors) > 4 || slices.Contains(ancestors, name) {
				return false
			}
			for _, next := range cfg.Projects[name] {
				edges++
				if edges > 32 || !validPath(next, append(ancestors, name)) {
					return false
				}
			}
			return true
		}
		if !validPath(root, nil) {
			return configuration{}, invalid
		}
	}
	return cfg, nil
}

type configKey struct{}

// Validate checks the file syntax and the fully expanded graph.
func Validate(data []byte) error {
	_, err := readConfig(bytes.NewReader(data))
	return err
}

// BaseConfig returns a fresh JSON snapshot of the startup configuration.
func BaseConfig() []byte {
	if config.Projects == nil {
		return []byte(`{"projects":{}}`)
	}
	data, _ := json.Marshal(config)
	return data
}

// WithConfig selects one immutable override for a request, including its RBAC checks.
func WithConfig(ctx context.Context, data []byte) (context.Context, error) {
	cfg, err := readConfig(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, configKey{}, cfg), nil
}

func current(ctx context.Context) configuration {
	if cfg, ok := ctx.Value(configKey{}).(configuration); ok {
		return cfg
	}
	return config
}

// Targets returns one project's direct links in priority order. Package
// gateways check their own route IDs and caller permissions at every hop.
func Targets(ctx context.Context, project string) []string {
	return slices.Clone(current(ctx).Projects[project])
}

// Repository binds a registry path to a project ID and its policy chain.
type Repository struct {
	Name      string
	ProjectID int64
	Ancestors []string
}

// Token issuance and reads share this walk. First authorized path wins.
// A denied node prunes its subtree before any descendants are queried.
func (cfg configuration) expand(ctx context.Context, repo string, allow func(int64, bool) bool) ([]Repository, error) {
	source, suffix, ok := strings.Cut(repo, "/")
	if !ok || suffix == "" || len(cfg.Projects[source]) == 0 {
		return nil, nil
	}
	seen := map[string]bool{}
	var result []Repository
	var walk func(string, []string) error
	walk = func(name string, ancestors []string) error {
		if seen[name] {
			return nil
		}
		seen[name] = true
		p, err := project.Ctl.GetByName(ctx, name)
		if err != nil {
			return err
		}
		if p == nil || p.Name != name || p.ProjectID <= 0 || p.Deleted {
			return errors.New("invalid linked project")
		}
		if !allow(p.ProjectID, len(ancestors) == 0) {
			return nil
		}
		if p.IsProxy() && len(cfg.Projects[name]) != 0 {
			return errors.New("proxy cache must be a leaf")
		}
		// GetByName includes metadata by default. Mirror the native proxy
		// filter even on tags, HEAD and projects that retained filter metadata.
		filter, _ := p.GetMetadata(models.ProMetaProxyCacheFilterPattern)
		kind, _ := p.GetMetadata(models.ProMetaProxyCacheFilterKind)
		matched, err := pattern.Match(suffix, filter, kind)
		if err != nil {
			return err
		}
		if !matched {
			return nil
		}
		result = append(result, Repository{Name: name + "/" + suffix, ProjectID: p.ProjectID, Ancestors: slices.Clone(ancestors)})
		for _, next := range cfg.Projects[name] {
			if err := walk(next, append(ancestors, name)); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(source, nil); err != nil {
		return nil, err
	}
	if len(result) < 2 {
		return nil, nil
	}
	return result, nil
}

// Grants signs only project IDs accessible through an authorized path. The
// source is always first. No partial grants survive an indeterminate lookup.
func Grants(ctx context.Context, access []*token.ResourceActions) map[string][]int64 {
	sec, ok := security.FromContext(ctx)
	cfg := current(ctx)
	if len(cfg.Projects) == 0 || !ok || !sec.IsAuthenticated() {
		return nil
	}
	var grants map[string][]int64
	for _, a := range access {
		if a == nil || a.Type != "repository" || !slices.Contains(a.Actions, "pull") {
			continue
		}
		repos, err := cfg.expand(ctx, a.Name, func(id int64, _ bool) bool {
			return sec.Can(ctx, rbac.ActionPull, rbacproject.NewNamespace(id).Resource(rbac.ResourceRepository))
		})
		if err != nil || len(repos) < 2 {
			continue
		}
		if grants == nil {
			grants = map[string][]int64{}
		}
		ids := make([]int64, len(repos))
		for i, repo := range repos {
			ids[i] = repo.ProjectID
		}
		grants[a.Name] = ids
	}
	return grants
}

type scoped struct {
	security.Context
	grants map[string][]int64
}

// Bind attaches verified link grants without changing any standard Can result.
func Bind(sec security.Context, grants map[string][]int64) security.Context {
	if len(grants) == 0 {
		return sec
	}
	return &scoped{sec, grants}
}

// Repositories repeats the walk against the active configuration, pinning
// every ancestor and destination to a grant after v2auth verifies the source.
func Repositories(ctx context.Context, repo string) ([]Repository, error) {
	sec, _ := security.FromContext(ctx)
	bound, ok := sec.(*scoped)
	if !ok || !bound.IsAuthenticated() {
		return nil, nil
	}
	ids := bound.grants[repo]
	if len(ids) < 2 {
		return nil, nil
	}
	return current(ctx).expand(ctx, repo, func(id int64, root bool) bool {
		if root {
			return id == ids[0]
		}
		return slices.Contains(ids[1:], id)
	})
}

// PullOnly checks the originally requested scopes, before Harbor replaces
// their actions with the caller's permissions. Upload and mount probes must
// never see a layer that is absent from the destination repository.
func PullOnly(ctx context.Context, access []*token.ResourceActions) bool {
	if len(current(ctx).Projects) == 0 || len(access) == 0 || len(access) > 16 {
		return false
	}
	for _, a := range access {
		if a == nil || a.Type != "repository" || len(a.Actions) != 1 || a.Actions[0] != "pull" {
			return false
		}
	}
	return true
}
