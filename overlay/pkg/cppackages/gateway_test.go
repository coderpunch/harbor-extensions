// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/lib"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/stretchr/testify/require"
)

type principal struct {
	security.Context
	action types.Action
}

func (p principal) IsAuthenticated() bool { return true }
func (p principal) IsSolutionUser() bool  { return false }
func (p principal) Can(_ context.Context, a types.Action, r types.Resource) bool {
	return a == p.action && r == "/project/7/repository"
}
func findProject(_ context.Context, name string, _ ...project.Option) (*project.Project, error) {
	return &project.Project{Name: name, ProjectID: 7}, nil
}

func file(t *testing.T, s string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "config")
	require.NoError(t, os.WriteFile(name, []byte(s), 0600))
	return name
}

const entry = `{"project":"demo","project_id":7,"format":"npm","url":"https://repo.test/npm/","publish":true}`

func TestLoad(t *testing.T) {
	for _, bad := range []string{
		entry + "," + entry, strings.Replace(entry, "https://", "http://", 1),
		strings.Replace(entry, "repo.test", "user:pass@repo.test", 1),
		strings.Replace(entry, "repo.test", "repo.test?secret=", 1),
		strings.Replace(entry, "/npm/", "/other/../npm/", 1),
		strings.Replace(entry, "/npm/", "/%2e%2e/", 1),
		strings.Replace(entry, "\"npm\"", "\"other\"", 1),
		strings.Replace(entry, "\"npm\"", "\"go\"", 1),
		strings.Replace(entry, "project_id", "typo", 1),
		strings.Replace(entry, "7", "0", 1),
		strings.Replace(entry, "true", `true,"publish":false`, 1),
		strings.Replace(entry, "true", fmt.Sprintf(`true,"authorization_file":%q`, file(t, "Basic abc\nX-Override: nope")), 1),
	} {
		_, err := load(file(t, `{"repositories":[`+bad+`]}`))
		require.Error(t, err, bad)
	}
}

func request(method, path string, a types.Action) *http.Request {
	r := httptest.NewRequest(method, prefix+path, strings.NewReader("payload"))
	r.SetBasicAuth("robot$demo+ci", "dummy")
	r.Header.Set("X-Forwarded-Host", "bad.example")
	r.Header.Set("X-HTTP-Method-Override", "DELETE")
	r.Header.Set("Cookie", "foo=bar")
	r.Header.Set("Content-Type", "application/json")
	return r.WithContext(security.NewContext(r.Context(), principal{action: a}))
}

func TestGateway(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer internal" || r.Header.Get("X-Forwarded-Host") != "" ||
			r.Header.Get("Cookie") != "" || r.Header.Get("X-HTTP-Method-Override") != "" || r.URL.RawQuery != "" {
			t.Error("request headers not isolated")
		}
		if r.Method == "PUT" {
			b, _ := io.ReadAll(r.Body)
			if string(b) != "payload" {
				t.Error("missing publish body")
			}
		}
		switch r.URL.Path {
		case "/npm/@org/widget":
			if r.URL.EscapedPath() != "/npm/@org%2Fwidget" {
				t.Errorf("scope encoding: %s", r.URL.EscapedPath())
			}
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Set-Cookie", "bad=1")
			w.Header().Set("Location", "https://private.example")
			w.Header().Set("Content-Security-Policy", "default-src *")
			_, _ = io.WriteString(w, "data")
		case "/npm/redirect":
			http.Redirect(w, r, "/npm/private", 302)
		default:
			http.Error(w, "internal backend details", 404)
		}
	}))
	defer upstream.Close()
	config := strings.Replace(entry, "https://repo.test", upstream.URL, 1)
	config = strings.Replace(config, "true", fmt.Sprintf(`true,"authorization_file":%q`, file(t, "Bearer internal\n")), 1)
	repos, err := load(file(t, `{"repositories":[`+config+`]}`))
	require.NoError(t, err)
	call := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		repos.serve(w, r, findProject, upstream.Client().Transport)
		return w
	}
	for _, tc := range []struct {
		method, path string
		action       types.Action
		want         int
	}{
		{"GET", "npm/demo/@org%2Fwidget", rbac.ActionPull, 200},
		{"PUT", "npm/demo/@org%2fwidget", rbac.ActionPush, 200},
		{"HEAD", "npm/demo/@org/widget", rbac.ActionPull, 200},
		{"GET", "npm/demo/redirect", rbac.ActionPull, 502},
		{"GET", "npm/demo/missing", rbac.ActionPull, 404},
		{"PUT", "npm/demo/foo", rbac.ActionPull, 403},
		{"GET", "npm/demo/foo", rbac.ActionPush, 403},
		{"DELETE", "npm/demo/foo", rbac.ActionPush, 405},
		{"PUT", "npm/demo/-/user", rbac.ActionPush, 404},
		{"GET", "go/demo/version", rbac.ActionPull, 404},
		{"GET", "npm/other/foo", rbac.ActionPull, 404},
		{"GET", "npm/demo/foo?method=delete", rbac.ActionPull, 400},
	} {
		w := call(request(tc.method, tc.path, tc.action))
		require.Equal(t, tc.want, w.Code, tc.path)
		require.Empty(t, w.Header().Get("Location"))
		require.Empty(t, w.Header().Get("Set-Cookie"))
		require.NotContains(t, w.Body.String(), "internal")
		if tc.want == 200 {
			require.Equal(t, "application/octet-stream", w.Header().Get("Content-Type"))
			require.Equal(t, "attachment", w.Header().Get("Content-Disposition"))
			require.Equal(t, "nosniff", w.Header().Get("X-Content-Type-Options"))
			require.Contains(t, w.Header().Get("Content-Security-Policy"), "sandbox")
			if tc.method != "HEAD" {
				require.Equal(t, "data", w.Body.String())
			}
		}
	}
	for _, path := range []string{"..", "foo/../../etc", "%2e%2e", "%252e%252e", "a%2F..%2fb", "x%5Cy", "%00", "//host", "foo;bad", "a/./b", ".git/config"} {
		require.Equal(t, 400, call(request("GET", "npm/demo/"+path, rbac.ActionPull)).Code, path)
	}
	r := request("GET", "npm/demo/foo", rbac.ActionPull)
	require.Equal(t, 401, call(r.WithContext(context.Background())).Code)
	require.Equal(t, 401, call(r.WithContext(lib.WithCarrySession(r.Context(), true))).Code)
	r.Header.Del("Authorization")
	require.Equal(t, 401, call(r).Code)
	changed := repos["npm/demo"]
	changed.ID = 9
	repos["npm/demo"] = changed
	require.Equal(t, 403, call(request("GET", "npm/demo/foo", rbac.ActionPull)).Code)
	require.EqualValues(t, 5, calls.Load())
}

func TestPublishRules(t *testing.T) {
	for _, tc := range []struct {
		format, path string
		publish      bool
	}{
		{"npm", "@org/foo", true}, {"npm", "-/v1/login", false}, {"maven", "org/foo/bar.jar", true},
		{"pypi", "", true}, {"pypi", "simple/pkg/", false}, {"cargo", "api/v1/crates/new", true},
		{"cargo", "api/v1/crates/name/owners", false}, {"nix", "nar/abc123.nar.xz", true},
		{"nix", "nix-cache-info", false}, {"go", "github.com/!foo/bar/@v/list", false}, {"homebrew", "bottle.tar.gz", false},
	} {
		repo := repository{Format: tc.format}
		require.False(t, repo.canPublish(tc.path))
		repo.Publish = true
		require.Equal(t, tc.publish, repo.canPublish(tc.path), tc.format)
	}
}

func TestFormats(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/data/") {
			t.Error("route left repository")
		}
		if r.Header.Get("Authorization") != "" {
			t.Error("unexpected backend auth")
		}
		if strings.HasPrefix(r.URL.Path, "/data/pypi/") {
			if r.Header.Get("Accept") != "application/vnd.pypi.simple.v1+json" {
				t.Error("missing PyPI JSON negotiation")
			}
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json; charset=utf-8")
		}
		_, _ = io.WriteString(w, r.URL.Path)
	}))
	defer server.Close()
	for format, path := range map[string]string{
		"npm": "@scope/pkg/-/pkg-1.0.0.tgz", "maven": "org/example/pkg/1.0/pkg-1.0.jar",
		"cargo": "config.json", "pypi": "simple/pkg/", "go": "example.org/!foo/bar/@v/v1.0.0+incompatible.info",
		"homebrew": "foo--1.0.arm64_sonoma.bottle.tar.gz", "nix": "nar/abc123.nar.xz",
	} {
		cfg := fmt.Sprintf(`{"repositories":[{"project":"demo","project_id":7,"format":%q,"url":%q}]}`, format, server.URL+"/data/"+format+"/")
		repos, err := load(file(t, cfg))
		require.NoError(t, err)
		w := httptest.NewRecorder()
		repos.serve(w, request("GET", format+"/demo/"+path, rbac.ActionPull), findProject, server.Client().Transport)
		require.Equal(t, 200, w.Code, format)
		require.Equal(t, "/data/"+format+"/"+path, w.Body.String())
		if format == "pypi" {
			require.Equal(t, "application/vnd.pypi.simple.v1+json", w.Header().Get("Content-Type"))
		}
		w = httptest.NewRecorder()
		repos.serve(w, request("PUT", format+"/demo/"+path, rbac.ActionPush), findProject, server.Client().Transport)
		require.Equal(t, 405, w.Code)
	}
}

func TestUploadLimits(t *testing.T) {
	repos, err := load(file(t, `{"repositories":[`+entry+`]}`))
	require.NoError(t, err)
	for _, tc := range []struct {
		size     int64
		encoding string
		status   int
	}{
		{-1, "", 411}, {maxUpload + 1, "", 413}, {3, "gzip", 415},
	} {
		req := request("PUT", "npm/demo/foo", rbac.ActionPush)
		req.ContentLength = tc.size
		req.Header.Set("Content-Encoding", tc.encoding)
		w := httptest.NewRecorder()
		repos.serve(w, req, findProject, nil)
		require.Equal(t, tc.status, w.Code)
	}
}
