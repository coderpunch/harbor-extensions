// SPDX-License-Identifier: Apache-2.0

package middlewares

import (
	"net/http"
	"strings"

	"github.com/goharbor/harbor/src/pkg/cpadmin"
	"github.com/goharbor/harbor/src/pkg/cporg"
	"github.com/goharbor/harbor/src/pkg/cppackages"
	"github.com/goharbor/harbor/src/pkg/cpreports"
	"github.com/goharbor/harbor/src/server/middleware/security"
)

// Match once for both transaction selection and authenticated dispatch.
// Do not exempt neighboring Harbor routes from the transaction middleware.
func extensionHandler(path string) http.HandlerFunc {
	switch {
	case path == cpadmin.FeaturesPath || path == cpadmin.PortalPath:
		return cpadmin.ServeHTTP
	case path == cporg.Path || strings.HasPrefix(path, cporg.Path+"/"):
		return cporg.ServeHTTP
	case path == cpreports.Path || strings.HasPrefix(path, cpreports.Path+"/"):
		return cpreports.ServeHTTP
	case path == cpadmin.ProjectIdentityPath:
		return cpadmin.ServeProjectIdentity
	case path == "/api/cp/v1/identity":
		return security.WorkloadIdentityAdmin
	case path == cppackages.PortalPath || strings.HasPrefix(path, "/api/cp/v1/pkg/"):
		return servePackages
	default:
		return nil
	}
}

func servePackages(w http.ResponseWriter, r *http.Request) {
	if !cpadmin.PackagesAllowed(r.Context()) {
		http.NotFound(w, r)
		return
	}
	if r.URL.Path == cppackages.PortalPath {
		cppackages.ServePortal(w, r)
		return
	}
	cppackages.ServeHTTP(w, r)
}

func isExtensionRequest(r *http.Request) bool {
	return extensionHandler(r.URL.Path) != nil
}

// Harbor authentication and read-only checks precede dispatch. Each
// extension manages its own transaction boundaries.
func extensions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handler := extensionHandler(r.URL.Path); handler != nil {
			handler(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// packageAlias recognizes the native package URL before any path-specific
// authentication or transaction checks. Preserve single-encoded npm scopes,
// module escapes, the original query and the request body without redirects.
func packageAlias(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/pkg/") {
			if !strings.HasPrefix(r.URL.EscapedPath(), "/pkg/") {
				http.NotFound(w, r)
				return
			}
			const base = "/api/cp/v1"
			r = r.Clone(r.Context())
			r.URL.Path = base + r.URL.Path
			if r.URL.RawPath != "" {
				r.URL.RawPath = base + r.URL.RawPath
			}
			r.RequestURI = r.URL.RequestURI()
		}
		next.ServeHTTP(w, r)
	})
}
