// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"time"

	"github.com/goharbor/harbor/src/common/rbac"
	projectrbac "github.com/goharbor/harbor/src/common/rbac/project"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
)

// PortalPath is a separate user endpoint. Package client URLs must never
// accept browser cookies in place of their own credentials.
const PortalPath = "/api/cp/v1/packages"

type portalRoute struct {
	Format  string `json:"format"`
	Mode    string `json:"mode"`
	Publish bool   `json:"publish"`
	Details bool   `json:"details"`
}

type portalProject struct {
	Project string        `json:"project"`
	ID      int64         `json:"project_id"`
	Routes  []portalRoute `json:"routes"`
}

type portalVersion struct {
	Version string      `json:"version"`
	Yanked  *bool       `json:"yanked,omitempty"`
	PyPI    *portalPyPI `json:"pypi,omitempty"`
}

// A store path identifies a single NAR, with no package version selector.
type portalNix struct {
	StorePath string `json:"store_path"`
	NarHash   string `json:"nar_hash"`
	NarSize   uint64 `json:"nar_size,string"` // exact bytes, even beyond JS safe integers
}

type portalPackage struct {
	Project  string          `json:"project"`
	Format   string          `json:"format"`
	Name     string          `json:"name"`
	Version  string          `json:"version,omitempty"`
	Versions []portalVersion `json:"versions"`
	Readme   string          `json:"readme,omitempty"`
	Nix      *portalNix      `json:"nix,omitempty"`
}

type portalStore func(context.Context, repository) (nativeStore, error)

func localPortalStore(ctx context.Context, repo repository) (nativeStore, error) {
	if repo.Storage != "harbor" {
		return nativeStore{}, errRegistry
	}
	return repo.packageStore(ctx, backend)
}

func portalQuery(raw string) (url.Values, bool) {
	if len(raw) > 2048 {
		return nil, false
	}
	q, err := url.ParseQuery(raw)
	if err != nil || !projectName.MatchString(q.Get("project")) {
		return nil, false
	}
	for k, v := range q {
		if len(v) != 1 || v[0] == "" {
			return nil, false
		}
		switch k {
		case "project":
		case "name":
			if len(v[0]) > 512 {
				return nil, false
			}
		case "format":
			if _, known := publishMethod[v[0]]; !known {
				return nil, false
			}
		case "version":
			if q.Get("format") != "cargo" || !cargoCacheVersion(v[0]) {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	return q, q.Has("format") == q.Has("name") &&
		(q.Get("format") != "nix" || nixStoreHash.MatchString(q.Get("name")))
}

// ServePortal returns setup information and read-only metadata for a named
// project. No client-provided paths are forwarded to a package upstream.
func ServePortal(w http.ResponseWriter, r *http.Request) {
	configured.servePortal(w, r, project.Ctl.GetByName, localPortalStore)
}

func (repos repositories) servePortal(w http.ResponseWriter, r *http.Request, lookup projectLookup, open portalStore) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	fail := func(status int) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": http.StatusText(status)})
	}
	if len(repos) == 0 || r.URL.Path != PortalPath {
		fail(404)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(405)
		return
	}
	user, ok := security.FromContext(r.Context())
	if !ok || user == nil || !user.IsAuthenticated() || user.IsSolutionUser() || user.Name() != "local" {
		fail(401)
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		fail(403)
		return
	}
	q, ok := portalQuery(r.URL.RawQuery)
	if !ok {
		fail(400)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	name := q.Get("project")
	p, err := lookup(ctx, name)
	if err != nil || p == nil || p.Deleted || p.Name != name || p.ProjectID <= 0 {
		fail(403)
		return
	}
	resource := projectrbac.NewNamespace(p.ProjectID).Resource(rbac.ResourceRepository)
	if !user.Can(ctx, rbac.ActionPull, resource) {
		fail(403)
		return
	}
	// Deliberately omit service credentials, storage URLs and upstream details.
	listing := portalProject{Project: name, ID: p.ProjectID}
	canPush := !q.Has("format") && user.Can(ctx, rbac.ActionPush, resource)
	for format := range publishMethod {
		repo, ok := repos[format+"/"+name]
		if !ok || repo.ID != p.ProjectID || repo.disabled(ctx) {
			continue
		}
		view := portalRoute{Format: format, Mode: "external", Publish: repo.Publish && canPush}
		if repo.Storage == "harbor" {
			view.Mode = "hosted"
			if repo.Upstream != nil {
				view.Mode = "cache"
			}
			view.Details = true
		}
		if q.Get("format") == format && view.Details {
			repo.servePortalPackage(ctx, w, q, open, fail)
			return
		}
		listing.Routes = append(listing.Routes, view)
	}
	if q.Has("format") || len(listing.Routes) == 0 {
		fail(404)
		return
	}
	sort.Slice(listing.Routes, func(i, j int) bool { return listing.Routes[i].Format < listing.Routes[j].Format })
	_ = json.NewEncoder(w).Encode(listing)
}

func (repo repository) servePortalPackage(ctx context.Context, w http.ResponseWriter, q url.Values, open portalStore, fail func(int)) {
	select {
	case packageSlots <- struct{}{}:
		defer func() { <-packageSlots }()
	default:
		fail(503)
		return
	}
	store, err := open(ctx, repo)
	if err != nil {
		fail(503)
		return
	}
	pkg := portalPackage{Project: repo.Project, Format: repo.Format, Name: q.Get("name")}
	err = repo.loadPortalPackage(ctx, store, &pkg, q.Get("version"))
	switch {
	case errors.Is(err, errPackageReview):
		fail(http.StatusForbidden)
	case errors.Is(err, errPortalSelector):
		fail(400)
	case errors.Is(err, errMissing):
		fail(404)
	case err != nil:
		fail(503)
	case len(pkg.Versions) == 0 && pkg.Nix == nil:
		fail(404)
	default:
		_ = json.NewEncoder(w).Encode(pkg)
	}
}
