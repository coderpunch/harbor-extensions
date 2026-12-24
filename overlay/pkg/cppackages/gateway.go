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
	repo, found := repos[format+"/"+name]
	if !found || !trailing || repo.disabled(ctx) {
		http.Error(w, "repository unavailable", 404)
		return
	}
	if len(r.URL.Path) > 4096 || !validPath(path) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "invalid package URL", 400)
		return
	}
	// npm account, token and administrative routes are outside the package API.
	if format == "npm" && (path == "-" || strings.HasPrefix(path, "-/")) {
		http.Error(w, "unsupported npm endpoint", 404)
		return
	}
	seeding := repo.Storage == "harbor" && strings.HasPrefix(path, "_seed/")
	action := rbac.ActionPull
	if r.Method != "GET" && r.Method != "HEAD" {
		allow := "GET, HEAD"
		publish, method := repo.canPublish(path), publishMethod[format]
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
		action = rbac.ActionPush
	}
	p, err := lookup(ctx, name)
	if err != nil || p == nil || p.Deleted || p.Name != name || p.ProjectID != repo.ID ||
		!actor.Can(ctx, action, projectrbac.NewNamespace(repo.ID).Resource(rbac.ResourceRepository)) {
		http.Error(w, "project access denied", 403)
		return
	}
	if repo.Storage == "harbor" {
		if seeding && (!repo.Seed || r.Method != http.MethodPut || !maySeed(actor, repo.ID)) {
			http.Error(w, "seed access denied", 403)
			return
		}
		repo.native(w, r, path, seeding, transport)
		return
	}
	repo.forward(w, r, path, transport)
}
