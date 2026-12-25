// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/stretchr/testify/require"
)

type portalUser struct {
	principal
	kind string
	push bool
}

func (u portalUser) Name() string { return u.kind }
func (u portalUser) Can(ctx context.Context, action types.Action, res types.Resource) bool {
	return u.principal.Can(ctx, action, res) || u.push && action == rbac.ActionPush && res == "/project/7/repository"
}

func portalRequest(ctx context.Context, repos repositories, store nativeStore, query string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, "GET", PortalPath+"?project=demo"+query, nil)
	w := httptest.NewRecorder()
	repos.servePortal(w, r, findProject, func(context.Context, repository) (nativeStore, error) { return store, nil })
	return w
}

func TestPortalProjectAccess(t *testing.T) {
	actor := portalUser{principal: principal{action: rbac.ActionPull}, kind: "local"}
	ctx := security.NewContext(t.Context(), actor)
	route := repository{Project: "demo", ID: 7, Storage: "harbor", Format: "cargo", Publish: true, URL: "https://not-visible.test/", authorization: "hidden"}
	routes := repositories{
		"cargo/demo":  route,
		"go/demo":     {Project: "demo", ID: 7, Format: "go", Storage: "harbor", Upstream: &upstream{URL: "https://not-visible.test/", authorization: "hidden"}},
		"npm/demo":    {Project: "demo", ID: 7, Format: "npm", Storage: "external", Publish: true},
		"nix/demo":    {Project: "demo", ID: 7, Format: "nix", Storage: "harbor"},
		"pypi/demo":   {Project: "demo", ID: 8, Format: "pypi", Storage: "harbor"},
		"maven/other": {Project: "other", ID: 9, Format: "maven", Storage: "harbor"},
	}
	got := portalRequest(ctx, routes, nativeStore{}, "")
	require.Equal(t, 200, got.Code)
	require.Equal(t, "private, no-store", got.Header().Get("Cache-Control"))
	require.JSONEq(t, `{"project":"demo","project_id":7,"routes":[
		{"format":"cargo","mode":"hosted","publish":false,"details":true},
		{"format":"go","mode":"cache","publish":false,"details":true},
		{"format":"nix","mode":"hosted","publish":false,"details":true},
		{"format":"npm","mode":"external","publish":false,"details":false}]}`, got.Body.String())
	actor.push = true
	writable := portalRequest(security.NewContext(ctx, actor), routes, nativeStore{}, "")
	require.Equal(t, 2, strings.Count(writable.Body.String(), `"publish":true`))
	disabled := WithDisabledRoutes(ctx, map[string]bool{route.routeKey(): true})
	require.NotContains(t, portalRequest(disabled, routes, nativeStore{}, "").Body.String(), "cargo")
	for _, tc := range []struct {
		ctx                 context.Context
		method, query, site string
		status              int
	}{
		{t.Context(), "GET", "", "", 401},
		{security.NewContext(ctx, portalUser{kind: "robot"}), "GET", "", "", 401},
		{security.NewContext(ctx, portalUser{kind: "local"}), "GET", "", "", 403},
		{ctx, "GET", "", "same-site", 403},
		{ctx, "POST", "", "", 405},
		{disabled, "GET", "&format=cargo&name=fixture", "", 404},
		{ctx, "GET", "&format=pypi&name=fixture", "", 404},
		{ctx, "GET", "&format=nix&name=fixture", "", 400},
		{ctx, "GET", "&format=nix&name=" + strings.Repeat("e", 32), "", 400},
		{ctx, "GET", "&format=nix&name=" + nixAlphabet + ".narinfo", "", 400},
		{ctx, "GET", "&format=nix&name=" + nixAlphabet + "&version=1", "", 400},
		{ctx, "GET", "&format=nix&name=..%2f" + nixAlphabet, "", 400},
		{ctx, "GET", "&format=npm&name=fixture", "", 404},
		{ctx, "GET", "&format=cargo&name=fixture", "same-origin", 503},
		{ctx, "GET", "&format=npm&name=fixture&version=1.0.0", "", 400},
		{ctx, "GET", "&format=cargo&name=fixture&version=../../../other", "", 400},
		{ctx, "GET", "&project=other", "", 400},
		{ctx, "GET", "&format=npm", "", 400},
		{ctx, "GET", "&format=bad&name=demo", "", 400},
		{ctx, "GET", "&format=go&name=" + strings.Repeat("z", 513), "", 400},
		{ctx, "GET", "&format=go&name=" + strings.Repeat("z", 2048), "", 400},
		{ctx, "GET", "&operation=delete", "", 400},
		{ctx, "GET", "&format=go&name=%ZZ", "", 400},
	} {
		r := httptest.NewRequestWithContext(tc.ctx, tc.method, PortalPath+"?project=demo"+tc.query, nil)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		w := httptest.NewRecorder()
		routes.servePortal(w, r, findProject, func(context.Context, repository) (nativeStore, error) {
			require.Equal(t, 503, tc.status, "opened storage before access checks")
			return nativeStore{}, errors.New("hidden")
		})
		require.Equal(t, tc.status, w.Code, tc.query)
		require.NotContains(t, w.Body.String(), "hidden")
	}
}

func TestPortalNix(t *testing.T) {
	ctx := security.NewContext(t.Context(), portalUser{principal: principal{action: rbac.ActionPull}, kind: "local"})
	key := nixAlphabet + ".narinfo"
	query := "&format=nix&name=" + nixAlphabet
	file, nar := sha256.Sum256([]byte("file")), sha256.Sum256([]byte("nar"))
	data := fmt.Sprintf(cacheNixInfo, "/nix/store", file, ".xz", "xz", file, 4, nar, 9007199254740993) +
		"Sig: private-name:never-forward\nUnknown: private\n"
	expected := fmt.Sprintf(`{"project":"demo","name":%q,"format":"nix","versions":[],
		"nix":{"store_path":"/nix/store/%s-fixture","nar_hash":"sha256:%x","nar_size":"9007199254740993"}}`, nixAlphabet, nixAlphabet, nar)
	store := cacheTestStore(t)
	route := repository{Project: "demo", ID: 7, Format: "nix", Storage: "harbor"}
	routes := repositories{"nix/demo": route}
	require.Equal(t, 404, portalRequest(ctx, routes, store, query).Code)
	// No archive is present. The detail lookup uses only local metadata.
	require.NoError(t, store.Save(ctx, key, []byte(data), false))
	w := portalRequest(ctx, routes, store, query)
	require.Equal(t, 200, w.Code)
	require.JSONEq(t, expected, w.Body.String())
	for _, bad := range []string{
		strings.Replace(data, nixAlphabet, strings.Repeat("a", 32), 1),
		strings.Replace(data, "URL: nar/", "URL: https://example.org/", 1),
		strings.Replace(data, "/nix/store", "/nix/../store", 1),
		strings.Replace(data, "NarHash: sha256:", "NarHash: md5:", 1),
		strings.Replace(data, "9007199254740993", "0", 1),
		data + "NarSize: 2\n",
	} {
		broken := cacheTestStore(t)
		require.NoError(t, broken.Save(ctx, key, []byte(bad), false))
		failure := portalRequest(ctx, routes, broken, query)
		require.Equal(t, 503, failure.Code)
		require.NotContains(t, failure.Body.String(), "private")
	}

	route = cacheMetadataFixture(t, "nix")
	route.ID, route.Storage, route.Upstream.Refresh = 7, "harbor", 300
	routes["nix/demo"] = route
	// Cached lookups never fall back to a hosted copy of the same store hash.
	require.Equal(t, 404, portalRequest(ctx, routes, store, query).Code)
	scoped := route.indexCacheKey(key)
	require.NoError(t, store.Save(ctx, ".meta/"+scoped, []byte(data), true))
	require.Equal(t, 404, portalRequest(ctx, routes, store, query).Code)
	mark := func(when int64, body string) {
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(body)))
		stamp, err := json.Marshal(cacheStamp{Checked: when, Digest: digest})
		require.NoError(t, err)
		require.NoError(t, store.Save(ctx, ".meta/.checked/"+scoped, stamp, true))
	}
	now := time.Now().Unix()
	mark(now-600, data)
	require.Equal(t, 404, portalRequest(ctx, routes, store, query).Code)
	mark(now, "mismatch")
	require.Equal(t, 404, portalRequest(ctx, routes, store, query).Code)
	mark(now, data)
	w = portalRequest(ctx, routes, store, query)
	require.Equal(t, 200, w.Code)
	require.JSONEq(t, expected, w.Body.String())
	bad := strings.Replace(data, nixAlphabet, strings.Repeat("a", 32), 1)
	mark(now, bad)
	require.NoError(t, store.Save(ctx, ".meta/"+scoped, []byte(bad), true))
	require.Equal(t, 503, portalRequest(ctx, routes, store, query).Code)
}

func TestPortalIndexFormats(t *testing.T) {
	ctx := security.NewContext(t.Context(), portalUser{principal: principal{action: rbac.ActionPull}, kind: "local"})
	store := cacheTestStore(t)
	for _, tc := range []struct{ format, name, key, body, version, invalid string }{
		{"npm", "@scope/test", ".meta/npm/@scope/test.json", `{"name":"@scope/test","dist-tags":{"latest":"1.0.0"},"versions":{"1.0.0":{"name":"@scope/test","version":"1.0.0"}}}`, "1.0.0", "../test"},
		{"pypi", "Demo_Pkg", pypiMetadata, `{"demo-pkg":{"demo_pkg-1.0-py3-none-any.whl":{},"demo-pkg-1.0.tar.gz":{}}}`, "1.0", "test/simple/"},
		{"go", "example.test/MyDemo", ".meta/example.test/!my!demo/@v/list", "v1.0.0\n", "v1.0.0", "example.test/../secret"},
		{"maven", "org.example:test", ".meta/org/example/test/maven-metadata.xml", `<metadata><groupId>org.example</groupId><artifactId>test</artifactId><versioning><release>1.0</release><versions><version>1.0</version></versions></versioning></metadata>`, "1.0", "org.example:../test"},
		{"homebrew", "openssl@3", ".meta/api/formula/openssl@3.json", `{"name":"openssl@3","versions":{"stable":"3.6.1"}}`, "3.6.1", "../test"},
	} {
		t.Run(tc.format, func(t *testing.T) {
			routes := repositories{tc.format + "/demo": {Project: "demo", ID: 7, Storage: "harbor", Format: tc.format}}
			require.NoError(t, store.Save(ctx, tc.key, []byte(tc.body), true))
			prefix := "&format=" + tc.format + "&name="
			w := portalRequest(ctx, routes, store, prefix+url.QueryEscape(tc.name))
			require.Equal(t, 200, w.Code, w.Body.String())
			var pkg portalPackage
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &pkg))
			want := portalVersion{Version: tc.version}
			if tc.format == "pypi" {
				want.PyPI = &portalPyPI{Source: true, Wheel: true, GenericPy3: true}
			}
			require.Equal(t, []portalVersion{want}, pkg.Versions)
			require.Equal(t, 400, portalRequest(ctx, routes, store, prefix+url.QueryEscape(tc.invalid)).Code)
			require.NoError(t, store.Save(ctx, tc.key, []byte("invalid"), true))
			require.Equal(t, 503, portalRequest(ctx, routes, store, prefix+url.QueryEscape(tc.name)).Code)
		})
	}
}

func TestPortalCargoDetails(t *testing.T) {
	ctx := security.NewContext(t.Context(), portalUser{principal: principal{action: rbac.ActionPull}, kind: "local"})
	store := cacheTestStore(t)
	routes := repositories{"cargo/demo": {Project: "demo", ID: 7, Storage: "harbor", Format: "cargo", Publish: true}}
	var index bytes.Buffer
	for _, version := range []string{"1.0.0", "1.0.1"} {
		payload := cargoTestArchive(t, "Fixture", version, "README.md")
		require.NoError(t, store.Save(ctx, "crates/Fixture/"+version+"/download", payload, false))
		index.WriteString(fmt.Sprintf(`{"name":"Fixture","vers":"%s","yanked":%v,"cksum":"%x"}`, version, version == "1.0.1", sha256.Sum256(payload)))
		index.WriteByte('\n')
	}
	key := ".meta/fi/xt/fixture"
	require.NoError(t, store.Save(ctx, key, index.Bytes(), true))
	query := "&format=cargo&name=fixture"
	w := portalRequest(ctx, routes, store, query)
	require.Equal(t, 200, w.Code)
	require.JSONEq(t, `{"project":"demo","format":"cargo","name":"Fixture","version":"1.0.0","versions":[{"version":"1.0.1","yanked":true},{"version":"1.0.0","yanked":false}],"readme":"pub fn test() {}\n"}`, w.Body.String())
	require.Contains(t, portalRequest(ctx, routes, store, query+"&version=1.0.1").Body.String(), `"version":"1.0.1","versions"`)
	require.Equal(t, 404, portalRequest(ctx, routes, store, query+"&version=2.0.0").Code)
	require.Equal(t, 400, portalRequest(ctx, routes, store, query+"%2f..").Code)
	for _, bad := range []string{
		index.String() + index.String(),
		strings.ReplaceAll(index.String(), "Fixture", "Other"),
		strings.ReplaceAll(index.String(), "false", "null"),
		regexp.MustCompile(`[a-f0-9]{64}`).ReplaceAllString(index.String(), strings.Repeat("f", 64)),
	} {
		require.NoError(t, store.Save(ctx, key, []byte(bad), true))
		w = portalRequest(ctx, routes, store, query)
		require.Equal(t, 503, w.Code)
		require.NotContains(t, w.Body.String(), "pub fn")
	}
}

func TestPortalCachedCargo(t *testing.T) {
	ctx := security.NewContext(t.Context(), portalUser{principal: principal{action: rbac.ActionPull}, kind: "local"})
	store := cacheTestStore(t)
	repo := repository{Project: "demo", ID: 7, Storage: "harbor", Format: "cargo", Upstream: &upstream{URL: "https://unused.invalid/"}}
	require.NoError(t, repo.configureCache())
	routes := repositories{"cargo/demo": repo}
	query := "&format=cargo&name=fixture"
	key := repo.indexCacheKey("fi/xt/fixture")
	data := []byte(fmt.Sprintf(`{"name":"fixture","vers":"1.2.3","yanked":false,"cksum":"%x","deps":[]}`, sha256.Sum256(nil)))
	require.NoError(t, store.Save(ctx, ".meta/"+key, data, true))
	stamp := func(when int64, digest string) {
		body, err := json.Marshal(cacheStamp{Checked: when, Digest: digest})
		require.NoError(t, err)
		require.NoError(t, store.Save(ctx, ".meta/.checked/"+key, body, true))
	}
	keyDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(data))
	for _, when := range []int64{time.Now().Unix(), time.Now().Add(-time.Hour).Unix(), 0} {
		if when == 0 {
			stamp(0, "")
		} else {
			stamp(when, keyDigest)
		}
		w := portalRequest(ctx, routes, store, query)
		if when != 0 && time.Since(time.Unix(when, 0)) < time.Minute {
			require.Equal(t, 200, w.Code)
			require.NotContains(t, w.Body.String(), "readme")
		} else {
			require.Equal(t, 404, w.Code)
		}
	}
}

func TestPortalReadme(t *testing.T) {
	for _, tc := range []struct{ readme, file, data, want string }{
		{`"notes/preview.md"`, "notes/preview.md", "<script>x</script>", "<script>x</script>"},
		{"false", "README.md", "suppressed", ""},
		{"true", "README.md", "shown", "shown"},
		{"true", "README.md", strings.Repeat("x", portalReadmeLimit+1), ""},
		{"true", "README", "a\x00b", ""},
		{`"../outside"`, "../outside", "hidden", ""},
	} {
		var b bytes.Buffer
		gz := gzip.NewWriter(&b)
		w := tar.NewWriter(gz)
		put := func(name, data string) {
			require.NoError(t, w.WriteHeader(&tar.Header{Name: "fixture-1.0.0/" + name, Size: int64(len(data)), Mode: 0644}))
			_, err := io.WriteString(w, data)
			require.NoError(t, err)
		}
		put(tc.file, tc.data)
		put("Cargo.toml", "[package]\nname='fixture'\nversion='1.0.0'\nreadme="+tc.readme+"\n")
		require.NoError(t, w.Close())
		require.NoError(t, gz.Close())
		txt, err := portalCargoReadme(t.Context(), b.Bytes(), "fixture", "1.0.0")
		require.NoError(t, err)
		require.Equal(t, tc.want, txt)
		corrupt := bytes.Clone(b.Bytes())
		corrupt[len(corrupt)-1] ^= 1
		_, err = portalCargoReadme(t.Context(), corrupt, "fixture", "1.0.0")
		require.ErrorIs(t, err, errIntegrity)
	}
}
func TestPortalCachedFormats(t *testing.T) {
	ctx := security.NewContext(t.Context(), portalUser{principal: principal{action: rbac.ActionPull}, kind: "local"})
	store := cacheTestStore(t)
	require.Equal(t, 404, portalRequest(ctx, nil, store, "").Code)
	_, err := localPortalStore(ctx, repository{Storage: "external"})
	require.ErrorIs(t, err, errRegistry)
	for _, tc := range []struct{ format, name, path, body string }{
		{"npm", cacheNPMName, cacheNPMName, cacheNPMPackument("https://source.test/packages/"+cacheNPMTarball, sha512.Sum512(nil))},
		{"pypi", "demo-pkg", "simple/demo-pkg/", strings.Replace(cachePyPIJSON(pypiTestWheel, sha256.Sum256(nil)), `"yanked":false`, `"yanked":"withdrawn"`, 1)},
		{"go", "example.test/fixture", "example.test/fixture/@v/list", "v1.2.3\n"},
		{"maven", "org.example:demo", "org/example/demo/maven-metadata.xml", `<metadata><groupId>org.example</groupId><artifactId>demo</artifactId><versioning><versions><version>1.2.3</version></versions></versioning></metadata>`},
		{"homebrew", "demo", "formula/demo.json", `{"name":"demo","versions":{"stable":"1.2.3"}}`},
	} {
		t.Run(tc.format, func(t *testing.T) {
			r := cacheMetadataFixture(t, tc.format)
			r.ID, r.Storage, r.Upstream.Refresh = 7, "harbor", 300
			routes := repositories{tc.format + "/demo": r}
			key := r.indexCacheKey(tc.path)
			data := []byte(tc.body)
			stamp, err := json.Marshal(cacheStamp{Checked: time.Now().Unix(), Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(data))})
			require.NoError(t, err)
			require.NoError(t, store.Save(ctx, ".meta/"+key, data, true))
			query := "&format=" + tc.format + "&name=" + url.QueryEscape(tc.name)
			// A cache entry without a matching refresh record is invisible.
			require.Equal(t, 404, portalRequest(ctx, routes, store, query).Code)
			require.NoError(t, store.Save(ctx, ".meta/.checked/"+key, stamp, true))
			w := portalRequest(ctx, routes, store, query)
			require.Equal(t, 200, w.Code, w.Body.String())
			require.Contains(t, w.Body.String(), "1.2.3")
			require.NotContains(t, w.Body.String(), "unsafe")
			require.NotContains(t, w.Body.String(), "source.test")
			if tc.format == "pypi" {
				require.Contains(t, w.Body.String(), `"yanked":true`)
			}
		})
	}
}
