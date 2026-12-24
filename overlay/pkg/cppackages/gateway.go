// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"net/http"
	"regexp"
	"strings"

	"github.com/goharbor/harbor/src/common/rbac"
	projectrbac "github.com/goharbor/harbor/src/common/rbac/project"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/lib"
)

const prefix = "/api/cp/v1/pkg/"

var (
	segment   = regexp.MustCompile("^[a-zA-Z0-9@!_+,~-][a-zA-Z0-9@!_+,.~-]*$")
	npmName   = regexp.MustCompile("^(@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9_][a-zA-Z0-9._~-]*$")
	nixObject = regexp.MustCompile("^([a-z0-9]{32}\\.narinfo|nar/[a-z0-9]+\\.nar(\\.(xz|bz2|zst|br|gz))?)$")
)

// Check decoded segments before reconstructing the URL. Never clean an unsafe
// segment into a different repository. A second decoding pass cannot add '/'
// or '..' because neither '%' nor a leading dot can survive this check.
func validPath(p string) bool {
	if p == "" {
		return true
	}
	for part := range strings.SplitSeq(strings.TrimSuffix(p, "/"), "/") {
		if !segment.MatchString(part) || strings.HasSuffix(part, ".") {
			return false
		}
	}
	return true
}

func (repo repository) canPublish(path string) bool {
	if !repo.Publish {
		return false
	}
	switch repo.Format {
	case "npm":
		return npmName.MatchString(path)
	case "pypi":
		return path == "" || path == "legacy/"
	case "maven":
		return strings.Count(path, "/") >= 2 && !strings.HasSuffix(path, "/")
	case "cargo":
		return path == "api/v1/crates/new"
	case "nix":
		return nixObject.MatchString(path)
	}
	return false
}

type projectLookup func(context.Context, string, ...project.Option) (*project.Project, error)

// ServeHTTP runs after Harbor's security and read-only middleware.
func ServeHTTP(w http.ResponseWriter, r *http.Request) {
	configured.serve(w, r, project.Ctl.GetByName, backend)
}

func (repos repositories) serve(w http.ResponseWriter, r *http.Request, lookup projectLookup, transport http.RoundTripper) {
	h := w.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	if len(repos) == 0 || !strings.HasPrefix(r.URL.Path, prefix) {
		http.Error(w, "repository unavailable", 404)
		return
	}
	ctx := r.Context()
	actor, ok := security.FromContext(ctx)
	auth := r.Header.Values("Authorization")
	// No session fallback if a package client sends bad credentials. Explicit
	// API authentication only, including for public projects.
	if !ok || !actor.IsAuthenticated() || actor.IsSolutionUser() || lib.GetCarrySession(ctx) ||
		len(auth) != 1 || !authorization.MatchString(auth[0]) || r.Header.Get("Origin") != "" {
		h.Set("WWW-Authenticate", `Basic realm="Harbor packages"`)
		http.Error(w, "authentication required", 401)
		return
	}
	format, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, prefix), "/")
	name, path, trailing := strings.Cut(rest, "/")
	sumAlias := format == "go-sumdb"
	if sumAlias {
		format = "go"
	}
	repo, found := repos[format+"/"+name]
	if !found || !trailing || repo.disabled(ctx) {
		http.Error(w, "repository unavailable", 404)
		return
	}
	if sumAlias {
		if repo.Upstream == nil || repo.Upstream.SumDB == nil {
			http.NotFound(w, r)
			return
		}
		path = repo.Upstream.SumDB.prefix + path
	}
	npmChanges := format == "npm" && repo.Storage == "harbor" && repo.Publish && repo.AllowDelete && repo.Upstream == nil
	readForEdit := npmChanges && r.Method == http.MethodGet && npmValidName(path) && r.URL.RawQuery == "write=true"
	cargoQuery := repo.Format == "cargo" && repo.Storage == "harbor" && cargoSearchQuery(r, path)
	if len(r.URL.Path) > 4096 || !repo.validCachePath(path) || r.URL.RawQuery != "" && !readForEdit && !cargoQuery || r.URL.ForceQuery {
		http.Error(w, "invalid package URL", 400)
		return
	}
	if repo.Upstream != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "read only cache", http.StatusForbidden)
		return
	}
	// Go can fall back to a direct connection if the probe returns 404 or
	// 410. On a configured route, reject unexpected database names explicitly.
	if format == "go" && repo.Upstream != nil && repo.Upstream.SumDB != nil &&
		strings.HasPrefix(path, "sumdb/") && strings.HasSuffix(path, "/supported") &&
		path != repo.Upstream.SumDB.prefix+"supported" {
		http.Error(w, "checksum database not configured", http.StatusForbidden)
		return
	}
	// npm account, token and administrative routes are outside the package API.
	npmTags := npmChanges && npmTagRoute(path, r.Method)
	if format == "npm" && !npmTags && (path == "-" || strings.HasPrefix(path, "-/")) {
		http.Error(w, "unsupported npm endpoint", 404)
		return
	}
	seeding := repo.Storage == "harbor" && strings.HasPrefix(path, "_seed/")
	action := rbac.ActionPull
	alsoDelete := false
	if r.Method != "GET" && r.Method != "HEAD" {
		action = rbac.ActionPush
		allow := "GET, HEAD"
		publish, method := repo.canPublish(path), publishMethod[format]
		if repo.Format == "cargo" && repo.Storage == "harbor" && repo.Publish {
			if required := cargoYankMethod(path); required != "" {
				publish, method = true, required
			}
		}
		if npmChanges {
			if npmTags {
				publish, method = true, r.Method
				alsoDelete = r.Method == http.MethodDelete
			} else if update, remove := npmChange(path, r.Method); remove {
				// An unpublish PUT replaces metadata and removes a version.
				// Check both permissions before entering the storage layer.
				publish, method = true, r.Method
				if update {
					alsoDelete = true
				} else {
					action = rbac.ActionDelete
				}
			}
		}
		if seeding {
			publish, method = repo.Seed, http.MethodPut
		}
		if publish {
			allow += ", " + method
		}
		if !publish || r.Method != method {
			h.Set("Allow", allow)
			http.Error(w, "unsupported method", 405)
			return
		}
	}
	p, err := lookup(ctx, name)
	resource := projectrbac.NewNamespace(repo.ID).Resource(rbac.ResourceRepository)
	if err != nil || p == nil || p.Deleted || p.Name != name || p.ProjectID != repo.ID ||
		!actor.Can(ctx, action, resource) || alsoDelete && !actor.Can(ctx, rbac.ActionDelete, resource) {
		http.Error(w, "project access denied", 403)
		return
	}
	if repo.Storage == "harbor" {
		if seeding && (!repo.Seed || r.Method != http.MethodPut || !maySeed(actor, repo.ID)) {
			http.Error(w, "seed access denied", 403)
			return
		}
		if repo.LinkedRead && action == rbac.ActionPull && !readForEdit && !npmTags {
			routes, err := repos.authorizedLinks(ctx, repo, p, actor, lookup)
			if err != nil {
				http.Error(w, "linked package lookup unavailable", 503)
				return
			}
			if len(routes) > 1 {
				r = r.WithContext(context.WithValue(ctx, linkedKey{}, routes))
			}
		}
		repo.native(w, r, path, seeding, transport)
		return
	}
	repo.forward(w, r, path, transport)
}
