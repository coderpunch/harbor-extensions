// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/stretchr/testify/require"
)

func TestCacheConfigurationAndAdmin(t *testing.T) {
	robot := file(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("robot$demo+cache:test")))
	auth := file(t, "Bearer upstream")
	loadRepo := func(storage, extra, source string) (repositories, error) {
		return load(file(t, fmt.Sprintf(`{"repositories":[{"format":"npm","project":"demo","project_id":7,"url":"https://core.test/","storage":%q,"authorization_file":%q,%s"upstream":{%s}}]}`, storage, robot, extra, source)))
	}
	const valid = `"url":"https://registry.test/npm/"`
	for _, bad := range []string{
		`"url":"http://registry.test/"`, `"url":"https://user:pass@other.test/"`,
		`"url":"https://registry.test/../"`, `"url":"https://registry.test/#frag"`,
		valid + `,"assets_url":"http://assets.test/"`, valid + `,"refresh_seconds":59`, valid + `,"refresh_seconds":86401`,
		valid + `,"unknown":1`, valid + `,"authorization_file":"relative"`,
		valid + fmt.Sprintf(`,"authorization_file":%q`, robot),
	} {
		_, err := loadRepo("harbor", "", bad)
		require.Error(t, err, bad)
	}
	for _, extra := range []string{`"publish":true,`, `"seed":true,`} {
		_, err := loadRepo("harbor", extra, valid)
		require.Error(t, err)
	}
	_, err := loadRepo("external", "", valid)
	require.Error(t, err)
	repos, err := loadRepo("harbor", "", valid+fmt.Sprintf(`,"authorization_file":%q`, auth))
	require.NoError(t, err)
	repo := repos["npm/demo"]
	old := configured
	t.Cleanup(func() { configured = old })
	configured = repos
	require.Equal(t, []Route{{Key: repo.routeKey(), Format: "npm", Project: "demo", RefreshSeconds: 300}}, Routes())
	for input, want := range map[int]int{1: 300, 60: 60, 86400: 86400, 86401: 300} {
		require.Equal(t, want, repo.refreshSeconds(WithRefreshSeconds(t.Context(), map[string]int{repo.routeKey(): input})))
	}
	next := repo
	next.ID++
	require.NotEqual(t, repo.routeKey(), next.routeKey())
	next = repo
	copied := *repo.Upstream
	next.Upstream = &copied
	next.Upstream.authorization = "Bearer changed"
	require.Equal(t, repo.routeKey(), next.routeKey())
	require.NotEqual(t, repo.cachePrefix(), next.cachePrefix())
	next.Upstream.URL = "https://another.test/"
	require.NotEqual(t, repo.routeKey(), next.routeKey())
	for _, tc := range []struct {
		method  string
		blocked bool
		want    int
	}{
		{"GET", true, 404}, {"PUT", false, 403}, {"GET", false, 403},
	} {
		r := request(tc.method, "npm/demo/fixture", rbac.ActionPush)
		r = r.WithContext(WithDisabledRoutes(r.Context(), map[string]bool{repo.routeKey(): tc.blocked}))
		w := httptest.NewRecorder()
		repos.serve(w, r, findProject, nil)
		require.Equal(t, tc.want, w.Code)
	}
}

func TestCacheAssetScope(t *testing.T) {
	repo := repository{Storage: "harbor", Format: "pypi", Upstream: &upstream{
		URL: "https://example.test/index/", AssetsURL: "https://files.test/download/",
	}}
	require.NoError(t, repo.configureCache())
	path, err := repo.assetPath("https://files.test/download/demo.whl", "simple/demo/")
	require.NoError(t, err)
	require.Equal(t, "demo.whl", path)
	for _, bad := range []string{
		"https://files.test/downloads/demo.whl", "https://files.test/other/demo.whl",
		"https://evil.test/download/demo.whl", "https://user@files.test/download/demo.whl",
		"http://files.test/download/demo.whl", "//files.test/download/demo.whl",
		"https://files.test/download/demo.whl?token=123", "https://files.test/download/demo.whl#frag",
		"https://files.test/download/../download/demo.whl", "https://files.test/download/a%2Fb",
		"https://files.test/download/%252e%252e/demo.whl", "https://files.test/download/%5cdemo.whl",
	} {
		_, err := repo.assetPath(bad, "simple/demo/")
		require.Error(t, err, bad)
	}
}

func cacheUnlocked(context.Context, string) (func(), error) { return func() {}, nil }

func TestCacheCredentialIsolation(t *testing.T) {
	const name = "fixture-1.0.tar.gz"
	const payload = "fixture data"
	var calls atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" || r.Header.Get("Range") != "" || r.Header.Get("Cookie") != "" ||
			r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("X-HTTP-Method-Override") != "" {
			t.Error("unsafe client fields forwarded")
		}
		w.Header().Set("Set-Cookie", "internal")
		switch r.URL.Path {
		case "/index/simple/fixture/":
			if r.Header.Get("Authorization") != "Bearer source" || r.Header.Get("Accept") != pypiAccept {
				t.Error("wrong index credentials or media")
			}
			_, _ = fmt.Fprintf(w, `{"meta":{"api-version":"1.0"},"name":"fixture","files":[{"filename":%q,"url":"/files/%s","hashes":{"sha256":"%x"}}]}`, name, name, sha256.Sum256([]byte(payload)))
		case "/files/" + name:
			if r.Header.Get("Authorization") != "" {
				t.Error("asset must be anonymous")
			}
			_, _ = io.WriteString(w, payload)
		default:
			t.Errorf("unapproved request to %q", r.URL.Path)
		}
	}))
	defer source.Close()
	repo := repository{Format: "pypi", Project: "demo", URL: "https://core.test/", Storage: "harbor", authorization: "Basic private", Upstream: &upstream{
		URL: source.URL + "/index/", AssetsURL: source.URL + "/files/", AuthFile: file(t, "Bearer source"),
	}}
	require.NoError(t, repo.configureCache())
	store := cacheTestStore(t)
	path := "packages/fixture/" + name
	call := func(method, byteRange string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := request(method, "pypi/demo/"+path, rbac.ActionPull)
		if byteRange != "" {
			r.Header.Set("Range", byteRange)
		}
		repo.serveCache(w, r, path, store, cacheUnlocked, source.Client().Transport)
		require.Empty(t, w.Header().Get("Set-Cookie"))
		return w
	}
	w := call("HEAD", "")
	require.Equal(t, 200, w.Code)
	require.Empty(t, w.Body.String())
	require.Equal(t, "miss", w.Header().Get("X-Harbor-Package-Cache"))
	source.Close()
	w = call("GET", "bytes=1-3")
	require.Equal(t, 206, w.Code)
	require.Equal(t, "hit", w.Header().Get("X-Harbor-Package-Cache"))
	require.Equal(t, payload[1:4], w.Body.String())
	require.EqualValues(t, 2, calls.Load())
}

func TestCacheRefreshAndWithdrawal(t *testing.T) {
	var status atomic.Int32
	status.Store(200)
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status.Load() == 200 {
			_, _ = io.WriteString(w, "v2.0.0\n")
			return
		}
		http.Error(w, "private", int(status.Load()))
	}))
	defer source.Close()
	repo := repository{Format: "go", Storage: "harbor", Upstream: &upstream{URL: source.URL + "/"}}
	require.NoError(t, repo.configureCache())
	store := cacheTestStore(t)
	const path = "example.org/test/@v/list"
	key := repo.cachePrefix() + path
	ctx := t.Context()
	seed := func(age time.Duration, data string) {
		require.NoError(t, store.Save(ctx, ".meta/"+key, []byte(data), true))
		stamp, err := json.Marshal(cacheStamp{Checked: time.Now().Add(-age).Unix(), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(data)))})
		require.NoError(t, err)
		require.NoError(t, store.Save(ctx, ".meta/.checked/"+key, stamp, true))
	}
	call := func(code int, result, body string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/", nil)
		repo.serveCache(w, r, path, store, cacheUnlocked, source.Client().Transport)
		require.Equal(t, code, w.Code)
		require.Equal(t, result, w.Header().Get("X-Harbor-Package-Cache"))
		require.NotContains(t, w.Body.String(), "private")
		if code == 200 {
			require.Equal(t, body, w.Body.String())
		}
	}
	seed(time.Hour, "v1.0.0\n")
	call(200, "miss", "v2.0.0\n")
	status.Store(503)
	call(200, "hit", "v2.0.0\n")
	seed(time.Hour, "v1.0.0\n")
	call(200, "stale", "v1.0.0\n")
	seed(25*time.Hour, "v1.0.0\n")
	call(502, "", "")
	for _, code := range []int32{401, 403, 404, 410} {
		seed(time.Hour, "v1.0.0\n")
		status.Store(code)
		want := 502
		if code == 404 || code == 410 {
			want = 404
		}
		call(want, "", "")
		status.Store(503)
		call(502, "", "")
	}
	seed(time.Minute, "v1.0.0\n")
	require.NoError(t, store.Save(ctx, ".meta/"+key, []byte("v2.0.0\n"), true))
	call(502, "", "") // changed layer with old freshness stamp
	seed(time.Hour, "v1.0.0\n")
	source.Close()
	call(200, "stale", "v1.0.0\n")
}

func TestCacheRejectsUpstreamErrors(t *testing.T) {
	var mode atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repo/a.test/foo/@v/v1.0.0.zip" {
			t.Errorf("unexpected request %s", r.URL.Path)
			return
		}
		switch mode.Load() {
		case 0:
			http.Redirect(w, r, "/private", 302)
			return
		case 1:
			w.Header().Set("Content-Encoding", "gzip")
		case 2:
			w.Header().Set("Content-Length", fmt.Sprint(maxUpload+1))
		case 3:
			w.Header().Set("X-Checksum-Sha256", strings.Repeat("a", 64))
		case 4:
			w.Header().Set("Content-Range", "bytes 0-1/4")
		case 5:
			w.WriteHeader(206)
		case 6:
			_, _ = io.WriteString(w, "<html>login</html>")
			return
		}
		_, _ = io.WriteString(w, "PK\x03\x04test")
	}))
	defer source.Close()
	repo := repository{Storage: "harbor", Format: "go", Upstream: &upstream{URL: source.URL + "/repo/"}}
	require.NoError(t, repo.configureCache())
	store := cacheTestStore(t)
	for i := range 8 {
		mode.Store(int32(i))
		w := httptest.NewRecorder()
		repo.serveCache(w, httptest.NewRequest("GET", "/", nil), "a.test/foo/@v/v1.0.0.zip", store, cacheUnlocked, source.Client().Transport)
		if i < 7 {
			require.Equal(t, 502, w.Code, i)
			require.Empty(t, w.Header().Get("Location"))
			require.Empty(t, w.Header().Get("X-Checksum-Sha256"))
			require.NotContains(t, w.Body.String(), "PK")
		} else {
			require.Equal(t, 200, w.Code)
			require.Equal(t, "miss", w.Header().Get("X-Harbor-Package-Cache"))
		}
	}
}

func TestCacheConcurrentMiss(t *testing.T) {
	var requests atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = io.WriteString(w, "module example.org/test\n")
	}))
	defer source.Close()
	repo := repository{Storage: "harbor", Format: "go", Upstream: &upstream{URL: source.URL + "/"}}
	require.NoError(t, repo.configureCache())
	store := cacheTestStore(t)
	var lease sync.Mutex
	var group sync.WaitGroup
	const path = "example.org/test/@v/v1.0.0.mod"
	lock := func(_ context.Context, key string) (func(), error) {
		if !strings.HasPrefix(key, store.repo+":") {
			t.Error("lease incorrectly scoped")
		}
		lease.Lock()
		return lease.Unlock, nil
	}
	for range 6 {
		group.Go(func() {
			w := httptest.NewRecorder()
			repo.serveCache(w, httptest.NewRequest("GET", "/", nil), path, store, lock, source.Client().Transport)
			if w.Code != 200 || w.Body.String() != "module example.org/test\n" {
				t.Errorf("read failed %d", w.Code)
			}
		})
	}
	group.Wait()
	require.EqualValues(t, 1, requests.Load())
}
