// SPDX-License-Identifier: Apache-2.0

package middlewares

import (
	"net/http"
	"strings"

	"github.com/goharbor/harbor/src/pkg/cppackages"
	"github.com/goharbor/harbor/src/server/middleware/security"
)

const (
	identityPath  = "/api/cp/v1/identity"
	packagePrefix = "/api/cp/v1/pkg/"
)

func isExtensionRequest(r *http.Request) bool {
	return r.URL.Path == identityPath || strings.HasPrefix(r.URL.Path, packagePrefix)
}

// These handlers use the existing Harbor security context. Neither writes
// Harbor data. External package operations use the backend's own transactions.
func extensions(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == identityPath:
			security.WorkloadIdentityAdmin(w, r)
		case strings.HasPrefix(r.URL.Path, packagePrefix):
			cppackages.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}
