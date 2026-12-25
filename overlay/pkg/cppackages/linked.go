// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"errors"
	"path"
	"strings"
	"time"

	"github.com/goharbor/harbor/src/common/rbac"
	projectrbac "github.com/goharbor/harbor/src/common/rbac/project"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/lib/pattern"
	"github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/cppolicy"
	"github.com/goharbor/harbor/src/pkg/project/models"
)

type linkedKey struct{}

// linkedRoutes returns the request's authorized routes in lookup order,
// including the requested project. Never widen a different repository's view.
func (repo repository) linkedRoutes(ctx context.Context) []repository {
	routes, _ := ctx.Value(linkedKey{}).([]repository)
	if len(routes) == 0 || routes[0].ID != repo.ID || routes[0].Project != repo.Project || routes[0].Format != repo.Format {
		return []repository{repo}
	}
	return routes
}

// The caller has already established source identity and pull permission.
// Recheck the live graph, project IDs, route switches and caller permissions
// for each request. A skipped edge must not make descendants reachable.
func (repos repositories) authorizedLinks(ctx context.Context, source repository, root *project.Project, actor security.Context, lookup projectLookup) ([]repository, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	routes := []repository{source}
	seen := map[string]bool{source.Project: true}
	var walk func(repository, *project.Project) error
	walk = func(repo repository, p *project.Project) error {
		optOut, _ := p.GetMetadata("linked_projects_opt_out")
		if p.IsProxy() || optOut == "true" {
			return nil
		}
		filter, _ := p.GetMetadata(models.ProMetaProxyCacheFilterPattern)
		kind, _ := p.GetMetadata(models.ProMetaProxyCacheFilterKind)
		matched, err := pattern.Match("cp-packages/"+repo.Format, filter, kind)
		if err != nil || !matched {
			return err
		}
		if p != root {
			repo.linkedRoot = source.root()
			repo.Publish, repo.AllowDelete = false, false
			routes = append(routes, repo)
		}
		// Reads use the destination project's robot via Core. Those reads
		// enforce the destination's own policies but cannot attest to an
		// ancestor's scanner or signer. Never forward across that boundary.
		if repo.Upstream != nil || p.ContentTrustEnabled() || p.ContentTrustCosignEnabled() || p.VulPrevented() || cppolicy.Restricted(p.Name) {
			return nil
		}
		for _, name := range cplinks.Targets(ctx, p.Name) {
			if seen[name] {
				continue
			}
			seen[name] = true
			child, ok := repos[source.Format+"/"+name]
			if !ok || child.Storage != "harbor" || child.URL != source.URL || child.disabled(ctx) {
				continue
			}
			if !repo.review.permitsLink(child.review) {
				continue
			}
			if !actor.Can(ctx, rbac.ActionPull, projectrbac.NewNamespace(child.ID).Resource(rbac.ResourceRepository)) {
				continue
			}
			target, err := lookup(ctx, name)
			if err != nil || target == nil || target.Deleted || target.ProjectID != child.ID || target.Name != name {
				return errRegistry
			}
			if p.IsPublic() && !target.IsPublic() {
				continue
			}
			if err := walk(child, target); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(source, root); err != nil {
		return nil, err
	}
	return routes, nil
}

// Resolve npm and Cargo by package name, including every version object.
// Otherwise an unpublished tarball or missing version could be silently
// substituted from another source. Maven signatures and checksums use the
// same project as the file they describe.
func linkedAnchor(format, key string) (string, bool) {
	switch format {
	case "npm":
		if name, _, ok := npmPayload(key); ok {
			return name, true
		}
		if npmValidName(key) {
			return key, true
		}
		if i := strings.LastIndexByte(key, '/'); i > 0 && npmValidName(key[:i]) && (npmValidTag(key[i+1:]) || npmValidVersion(key[i+1:])) {
			return key[:i], true
		}
	case "cargo":
		if key != "" && key == cargoIndexPath(path.Base(key)) {
			return key, true
		}
		parts := strings.Split(key, "/")
		if len(parts) == 4 && parts[0] == "crates" && parts[3] == "download" && cargoName.MatchString(parts[1]) && cargoCacheVersion(parts[2]) {
			return cargoIndexPath(parts[1]), true
		}
	case "maven":
		if ext := path.Ext(key); mavenChecksums[ext] > 0 {
			key = strings.TrimSuffix(key, ext)
		}
		key = strings.TrimSuffix(key, ".asc")
		return key, key != ""
	}
	return "", false
}

// Only a definitive miss at an authorized repository permits the next
// candidate. A storage denial, malformed envelope or transient failure stops
// lookup. After choosing an anchor, every response (including a miss) is final.
func resolveLinked(ctx context.Context, routes []repository, key string, local nativeStore) (repository, nativeStore, error) {
	// Bound the full walk to one normal manifest lookup budget, even for
	// deep graphs. The transferred artifact has its own longer deadline.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	client, ok := local.registry.(*registryClient)
	if !ok {
		return repository{}, nativeStore{}, errRegistry
	}
	for i, repo := range routes {
		store := local
		if i > 0 {
			var err error
			store, err = repo.packageStore(ctx, client.transport)
			if err != nil {
				return repository{}, nativeStore{}, err
			}
		}
		if err := repo.probeAnchor(ctx, key, store); err == nil {
			return repo, store, nil
		} else if !errors.Is(err, errMissing) {
			return repository{}, nativeStore{}, err
		}
	}
	return repository{}, nativeStore{}, errMissing
}

func (repo repository) probeAnchor(ctx context.Context, key string, store nativeStore) error {
	if repo.Upstream != nil {
		route, ok := repo.cacheRoute(key)
		if !ok {
			return errMissing
		}
		if route.index != nil {
			c := packageCache{repo: repo, store: store}
			previous, age, err := c.previous(ctx, repo.indexCacheKey(route.path))
			if err != nil {
				return err
			}
			if previous == nil {
				return errMissing
			}
			if age >= time.Duration(repo.refreshSeconds(ctx))*time.Second {
				return errUnavailable
			}
			return nil
		}
		key = repo.cachePrefix() + route.path
	} else {
		switch repo.Format {
		case "npm":
			key = ".meta/npm/" + key + ".json"
		case "cargo":
			// Older hosted routes may have an imported immutable sparse
			// index. Match serveCargo and the catalog's fallback order.
			if _, err := store.info(ctx, ".meta/"+key); !errors.Is(err, errMissing) {
				return err
			}
		case "maven":
			key = treeKey("maven", key)
		}
	}
	_, err := store.info(ctx, key)
	return err
}
