// SPDX-License-Identifier: Apache-2.0

package middlewares

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestExtensionRoutes(t *testing.T) {
	router := extensions(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/api/cp/v1/identity", 403},         // unauthenticated request
		{"/api/cp/v1/pkg/npm/demo/foo", 404}, // no configured repository
		{"/api/cp/v1/organizations", 404},    // disabled by default
		{"/api/cp/v1/organizations/example", 404},
		{"/api/cp/v1/project-identity", 404},
		{"/api/cp/v1/project-identity-other", 204},
		{"/api/cp/v1/packages", 404},
		{"/api/cp/v1/packages-other", 204},
		{"/api/cp/v1/reports", 404},
		{"/api/cp/v1/reports/export", 404},
		{"/api/cp/v1/reports-private", 204},
		{"/api/cp/v1/organizations2", 204},
		{"/api/cp/v1/identity-test", 204},
		{"/api/cp/v1/pkg-other", 204},
		{"/v2/", 204},
		{"/service/token", 204},
		{"/api/v2.0/projects", 204},
	} {
		req := httptest.NewRequest("GET", tc.path, nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != tc.status || isExtensionRequest(req) != (tc.status != 204) {
			t.Errorf("%s: got %d, expected %d", tc.path, w.Code, tc.status)
		}
	}
}

func TestPackageAlias(t *testing.T) {
	for _, tc := range []struct{ uri, want string }{
		{"/pkg/npm/p/@example%2Fapp?version=1%2B2", "/api/cp/v1/pkg/npm/p/@example%2Fapp?version=1%2B2"},
		{"/pkg/go/p/sumdb/sum.golang.org/supported", "/api/cp/v1/pkg/go/p/sumdb/sum.golang.org/supported"},
		{"/pkg-other/p", "/pkg-other/p"},
		{"/api/cp/v1/pkg/a", "/api/cp/v1/pkg/a"},
		{"/pkg%2Fnpm/foo", ""},
	} {
		req := httptest.NewRequest("PUT", tc.uri, nil)
		w := httptest.NewRecorder()
		var actual string
		packageAlias(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			actual = r.RequestURI
			if r.URL.RequestURI() != actual || r.Method != "PUT" {
				t.Fatal("inconsistent rewritten request")
			}
			w.WriteHeader(204)
		})).ServeHTTP(w, req)
		if actual != tc.want || req.RequestURI != tc.uri || (w.Code == 404) != (tc.want == "") {
			t.Errorf("%q got %q with status %d", tc.uri, actual, w.Code)
		}
	}
}
