// SPDX-License-Identifier: Apache-2.0

package middlewares

import (
	"net/http"
	"strings"

	"github.com/goharbor/harbor/src/pkg/cpadmin"
	"github.com/goharbor/harbor/src/pkg/cppackages"
	"github.com/goharbor/harbor/src/server/middleware/security"
)

const (
	identityPath  = "/api/cp/v1/identity"
	packagePrefix = "/api/cp/v1/pkg/"
)

func isExtensionRequest(r *http.Request) bool {
	return r.URL.Path == cpadmin.FeaturesPath || r.URL.Path == cpadmin.PortalPath || r.URL.Path == identityPath || strings.HasPrefix(r.URL.Path, packagePrefix)
}

// Harbor authentication and read-only checks precede dispatch. Settings writes
// and native package uploads manage their own transaction boundaries.
func extensions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == cpadmin.FeaturesPath || r.URL.Path == cpadmin.PortalPath:
			cpadmin.ServeHTTP(w, r)
		case r.URL.Path == identityPath:
			security.WorkloadIdentityAdmin(w, r)
		case strings.HasPrefix(r.URL.Path, packagePrefix):
			if !cpadmin.PackagesAllowed(r.Context()) {
				http.NotFound(w, r)
				return
			}
			cppackages.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}
