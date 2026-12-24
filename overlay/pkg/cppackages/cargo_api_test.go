// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common/rbac"
)

func TestCargoQuery(t *testing.T) {
	for _, raw := range []string{"q=widget&per_page=10", "per_page=1&q=Foo+Bar", "q=Rust%5F99", "q=", "q=a&per_page=100", ""} {
		_, _, ok := parseCargoSearch(raw)
		require.True(t, ok, raw)
	}
	for _, raw := range []string{"q=%2F", "q=foo%0D", "q=one&q=two", "q=a&per_page=10&per_page=10", "q=a%zz", "q=hello#", "per_page=0", "per_page=101", "per_page=-1", "per_page=1.0", "per_page=001", "token=sensitive", "q=" + strings.Repeat("a", 129), strings.Repeat(";", 600)} {
		_, _, ok := parseCargoSearch(raw)
		require.False(t, ok, raw)
	}
	r := httptest.NewRequest("GET", "https://example.test/api/v1/crates?q=frag", nil)
	require.True(t, cargoSearchQuery(r, cargoSearchPath))
	require.False(t, cargoSearchQuery(r, "api/v1/crates/foo/owners"))
	r.Method = "PUT"
	require.False(t, cargoSearchQuery(r, cargoSearchPath))
	for _, suffix := range []string{"api/v1/crates/owners", "api/v1/crates/foo/owners/", "api/v1/crates/foo/bar/owners", "api/v1/crates/../owners", "api/v1/crates/name/owner", "owner"} {
		require.Empty(t, cargoOwnerPath(suffix))
	}
}

func TestCargoAPIPermissions(t *testing.T) {
	for _, tc := range []struct {
		method, suffix string
		permission     rbac.Action
		want           int
	}{
		{"GET", "?q=foo", rbac.ActionPush, 403},
		{"GET", "/foo/owners", rbac.ActionPush, 403},
		{"GET", "?q=foo&per_page=101", rbac.ActionPull, 400},
		{"GET", "/foo/owners?other=1", rbac.ActionPull, 400},
		{"GET", "?q=one&q=two", rbac.ActionPull, 400},
		{"PUT", "/foo/owners", rbac.ActionPush, 405},
		{"DELETE", "/foo/owners", rbac.ActionDelete, 405},
	} {
		repos := repositories{"cargo/demo": {ID: 7, Project: "demo", Format: "cargo", Storage: "harbor", Publish: true}}
		req := request(tc.method, "cargo/demo/"+cargoSearchPath+tc.suffix, tc.permission)
		w := httptest.NewRecorder()
		repos.serve(w, req, findProject, nil)
		require.Equal(t, tc.want, w.Code, tc.suffix)
	}
}

func cargoAPIRow(name, version string, yanked bool) string {
	return fmt.Sprintf("{\"name\":%q,\"vers\":%q,\"deps\":[],\"cksum\":\"%x\",\"yanked\":%t}\n", name, version, sha256.Sum256([]byte("fixture")), yanked)
}

func TestCargoSummary(t *testing.T) {
	shard := cargoIndexPath("Example")
	first := cargoAPIRow("Example", "1.0.9", false)
	second := cargoAPIRow("Example", "1.0.10+vendor", false)
	top := cargoAPIRow("Example", "2.3.0", true)
	row, err := summarizeCargo(shard, []byte(second+first+top))
	require.NoError(t, err)
	require.Equal(t, "1.0.10+vendor", row.MaxVersion)
	require.Equal(t, "Example", row.Name)
	for _, broken := range []string{
		"", "{}", "bad", first + first, first + cargoAPIRow("example", "1.2.3", false), first + cargoAPIRow("Example", "1.0.9+alt", false),
		cargoAPIRow("Wrong", "1.2.3", false), cargoAPIRow("Example", "bad", false),
		strings.Replace(first, "cksum", "h", 1), strings.Replace(first, "false", "false,\"yanked\":true", 1),
	} {
		_, err = summarizeCargo(shard, []byte(broken))
		require.ErrorIs(t, err, errIntegrity)
	}
}

func TestCargoAPI(t *testing.T) {
	r := repository{Project: "demo", ID: 7, Format: "cargo"}
	s := &cargoTestStore{data: map[string][]byte{}}
	for _, name := range []string{"PreFix", "Fix", "Fixed", "Yanked"} {
		key := ".meta/" + cargoIndexPath(name)
		if name == "Fixed" {
			key = cargoIndexPath(name)
		}
		s.data[key] = []byte(cargoAPIRow(name, "1.0.1", name == "Yanked"))
	}
	lookup := func(_ context.Context, _ repository, term string) ([]string, error) {
		require.Equal(t, "fix", term)
		return []string{"prefix", "missing", "fixed", "fix", "yanked"}, nil
	}
	call := func(method, path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "https://example.test/"+cargoSearchPath+path, nil)
		w := httptest.NewRecorder()
		require.True(t, r.serveCargoAPI(w, req, strings.TrimPrefix(req.URL.Path, "/"), s, lookup))
		return w
	}
	got := call("GET", "?q=FIX&per_page=2")
	require.Equal(t, 200, got.Code)
	require.JSONEq(t, `{"crates":[{"name":"Fix","max_version":"1.0.1","description":"Harbor project demo"},{"name":"Fixed","max_version":"1.0.1","description":"Harbor project demo"}],"meta":{"total":3}}`, got.Body.String())
	require.Empty(t, call("HEAD", "?q=FIX").Body.Bytes())
	require.Equal(t, 400, call("GET", "?q=x&other=y").Code)
	require.Equal(t, 404, call("GET", "/missing/owners").Code)
	require.JSONEq(t, `{"users":[{"id":7,"login":"harbor:demo","name":"Harbor project demo"}]}`, call("GET", "/yanked/owners").Body.String())
	s.data[".meta/"+cargoIndexPath("prefix")] = []byte("broken")
	require.Equal(t, 502, call("GET", "?q=fix").Code)
	lookup = func(context.Context, repository, string) ([]string, error) { return nil, errCargoBroad }
	require.Equal(t, 422, call("GET", "?q=fix").Code)
}

func TestCargoCacheAPI(t *testing.T) {
	r := repository{Project: "demo", ID: 7, Format: "cargo", Storage: "harbor", URL: "https://harbor.test/", Upstream: &upstream{URL: "https://index.test/"}}
	require.NoError(t, r.configureCache())
	s := cacheTestStore(t)
	ctx := t.Context()
	key := r.indexCacheKey(cargoIndexPath("ExAmple"))
	data := []byte(cargoAPIRow("ExAmple", "1.0.1", false))
	require.NoError(t, s.Save(ctx, ".meta/"+key, data, true))
	mark := func(when time.Time) {
		stamp, err := json.Marshal(cacheStamp{Checked: when.Unix(), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data))})
		require.NoError(t, err)
		require.NoError(t, s.Save(ctx, ".meta/.checked/"+key, stamp, true))
	}
	lookup := func(context.Context, repository, string) ([]string, error) { return []string{"example"}, nil }
	owner := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		name := cargoSearchPath + "/ExAmple/owners"
		r.serveCache(w, httptest.NewRequest("GET", "https://example.test/"+name, nil), name, s, nil, nil)
		return w
	}
	require.Equal(t, 404, owner().Code)
	mark(time.Now())
	require.Equal(t, 200, owner().Code)
	w := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "https://example.test/api/v1/crates?q=example", nil)
	require.True(t, r.serveCargoAPI(w, req, cargoSearchPath, s, lookup))
	require.Contains(t, w.Body.String(), "ExAmple")
	mark(time.Now().Add(-time.Hour))
	require.Equal(t, 404, owner().Code)
	r.linkedRoot = "https://harbor.test/api/cp/v1/pkg/cargo/front/"
	require.Equal(t, 502, owner().Code)
}

func TestCargoLinkedSearch(t *testing.T) {
	f := makeLinks(t, "cargo")
	front := f.repos["cargo/front"]
	ctx := context.WithValue(t.Context(), linkedKey{}, []repository{front, f.repos["cargo/leaf"], f.repos["cargo/last"]})
	candidates := map[string][]string{"front": {"local"}, "leaf": {"same", "hidden"}, "last": {"same", "hidden", "another"}}
	lookup := func(_ context.Context, repo repository, _ string) ([]string, error) {
		return candidates[repo.Project], nil
	}
	for project, names := range candidates {
		for _, name := range names {
			version := "1.0.0"
			if project == "last" {
				version = "2.0.0"
			}
			index := cargoAPIRow(name, version, project == "leaf" && name == "hidden")
			require.NoError(t, f.store(t, project).Save(ctx, ".meta/"+cargoIndexPath(name), []byte(index), true))
		}
	}
	result, err := front.cargoSearch(ctx, f.store(t, "front"), lookup, "", 10)
	require.NoError(t, err)
	body, err := json.Marshal(result)
	require.NoError(t, err)
	require.JSONEq(t, `{"crates":[
        {"name":"another","max_version":"2.0.0","description":"Harbor project last"},
        {"name":"local","max_version":"1.0.0","description":"Harbor project front"},
        {"name":"same","max_version":"1.0.0","description":"Harbor project leaf"}
    ],"meta":{"total":3}}`, string(body))
}
