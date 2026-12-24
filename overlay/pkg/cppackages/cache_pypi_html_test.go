// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

func cachePyPIHTML(source string, sum [sha256.Size]byte) string {
	return fmt.Sprintf(`<!doctype html>
<html><head><meta name="pypi:repository-version" content="1.4"></head>
<body><h1>Links for Demo_Pkg</h1>
<a href="%s#sha256=%x" data-core-metadata="true" data-requires-python="&gt;=3">%s</a><br>
</body></html>`, source, sum, pypiTestWheel)
}

func TestCachePyPIHTML(t *testing.T) {
	repo := cacheMetadataFixture(t, "pypi")
	route, ok := repo.pypiCache("simple/demo-pkg/")
	require.True(t, ok)
	sum := sha256.Sum256(pypiWheel(t))
	raw := cachePyPIHTML("../../packages/v1/"+pypiTestWheel, sum)
	key := pypiFilePath("demo-pkg", pypiTestWheel)
	for _, tc := range []struct {
		attrs  string
		yanked any
	}{
		{"", nil},
		{" data-yanked", true},
		{` data-yanked=""`, true},
		{` data-yanked="&lt;obsolete&gt; &quot;now&quot;"`, `<obsolete> "now"`},
	} {
		body := strings.Replace(raw, "<a ", "<a"+tc.attrs+" ", 1)
		idx, err := route.index([]byte(body))
		require.NoError(t, err)
		require.Equal(t, cacheFile{path: "packages/v1/" + pypiTestWheel, digest: fmt.Sprintf("sha256:%x", sum)}, idx.files[key])
		var pkg pypiProject
		require.NoError(t, json.Unmarshal(idx.data, &pkg))
		require.Len(t, pkg.Files, 1)
		f := pkg.Files[0]
		require.Equal(t, repo.root()+key, f.URL)
		require.Equal(t, ">=3", f.RequiresPython)
		require.Equal(t, tc.yanked, f.Yanked)
		html, err := pkg.render(pypiHTML)
		require.NoError(t, err)
		require.Contains(t, string(html), repo.root()+key+fmt.Sprintf("#sha256=%x", sum))
		require.NotContains(t, string(html), "<obsolete>")
		require.NotContains(t, string(html), "core-metadata")
		require.Equal(t, tc.yanked != nil, strings.Contains(string(html), "data-yanked"))
	}
	assets, err := url.Parse("https://files.test/allowed/")
	require.NoError(t, err)
	repo.Upstream.assets, repo.Upstream.AssetsURL = assets, assets.String()
	body := cachePyPIHTML(assets.String()+"v1/"+pypiTestWheel, sum)
	idx, err := route.index([]byte(body))
	require.NoError(t, err)
	require.Equal(t, "v1/"+pypiTestWheel, idx.files[key].path)
	require.NotContains(t, string(idx.data), "files.test")
	_, err = route.index([]byte(raw))
	require.ErrorIs(t, err, errIntegrity)
}

func TestCachePyPIHTMLReject(t *testing.T) {
	repo := cacheMetadataFixture(t, "pypi")
	route, _ := repo.pypiCache("simple/demo-pkg/")
	sum := sha256.Sum256(pypiWheel(t))
	raw := cachePyPIHTML(pypiTestWheel, sum)
	for _, tc := range [][2]string{
		{`content="1.4"`, `content="2.0"`},
		{`<head>`, `<head><base href="https://other.test/">`},
		{`href="`, `href="https://other.test/files/`},
		{`href="`, `href="https://source.test/packages/forbidden/`},
		{`href="`, `href="../../packages/../other/`},
		{`href="`, `href="../../../packages/"`},
		{`href="`, `href="https://source.test/packages/packages/encoded%2F`},
		{`href="`, `href="./../`},
		{`href="`, `href="bad-name"`},
		{`href="`, `href="other" href="`},
		{"#sha256=", "?token=value#sha256="},
		{"#sha256=", "#sha512="},
		{"#sha256=", "#sha256=00"},
		{fmt.Sprintf("#sha256=%x", sum), ""},
		{">" + pypiTestWheel + "<", ">unrelated.whl<"},
		{">" + pypiTestWheel + "<", "><span>" + pypiTestWheel + "</span><"},
		{`</a>`, `</p>`},
		{"&gt;=3", strings.Repeat(">", 513)},
	} {
		_, err := route.index([]byte(strings.Replace(raw, tc[0], tc[1], 1)))
		require.ErrorIs(t, err, errIntegrity, tc[1])
	}
	for _, bad := range []string{"", "<html><body>Sign in</body></html>", raw + raw, "{" + raw, "\xff" + raw} {
		_, err := route.index([]byte(bad))
		require.ErrorIs(t, err, errIntegrity)
	}
}

func TestCachePyPIRepresentation(t *testing.T) {
	for _, tc := range [][2]string{
		{"", pypiMedia}, {"*/*", pypiMedia}, {pypiAccept, pypiMedia},
		{"application/vnd.pypi.simple.latest+html", pypiHTML},
		{"text/html", "text/html"}, {"APPLICATION/*", pypiMedia},
		{"text/html;q=0.2, " + pypiMedia + ";q=0.1", "text/html"},
		{pypiMedia + ";q=0, application/*;q=1", pypiHTML},
		{"text/html, */*;q=1", "text/html"},
		{"application/xml", ""}, {"text/html;q=0", ""},
		{"text/html;q=NaN", ""}, {"text/html;q=5", ""},
	} {
		require.Equal(t, tc[1], pypiRepresentation(tc[0]), tc[0])
	}
}

func TestCachePyPICrossRepresentation(t *testing.T) {
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", pypiMedia)
		body := cachePyPIJSON(pypiTestWheel, sha256.Sum256([]byte("fixture")))
		_, _ = io.WriteString(w, strings.Replace(body, `"yanked":false`, `"yanked":"<old>"`, 1))
	}))
	defer source.Close()
	repo := repository{Format: "pypi", Storage: "harbor", Project: "demo", URL: "https://core.test/", Upstream: &upstream{URL: source.URL + "/"}}
	require.NoError(t, repo.configureCache())
	store := cacheTestStore(t)
	get := func(method, media, etag string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, repo.root()+"simple/demo-pkg/", nil)
		r.Header.Set("Accept", media)
		if etag != "" {
			r.Header.Set("If-None-Match", etag)
		}
		repo.serveCache(w, r, "simple/demo-pkg/", store, cacheUnlocked, source.Client().Transport)
		require.Contains(t, w.Header().Values("Vary"), "Accept")
		return w
	}
	require.Equal(t, 406, get("GET", "application/xml", "").Code)
	w := get("GET", "text/html", "")
	require.Equal(t, 200, w.Code)
	require.Equal(t, "miss", w.Header().Get("X-Harbor-Package-Cache"))
	require.Equal(t, "text/html", w.Header().Get("Content-Type"))
	require.Contains(t, w.Body.String(), `data-yanked="&lt;old&gt;"`)
	require.NotContains(t, w.Body.String(), "core-metadata")
	tag := w.Header().Get("ETag")
	require.NotEmpty(t, tag)
	source.Close()
	w = get("GET", pypiMedia, tag)
	require.Equal(t, 200, w.Code)
	require.Equal(t, "hit", w.Header().Get("X-Harbor-Package-Cache"))
	require.Equal(t, pypiMedia, w.Header().Get("Content-Type"))
	require.NotEqual(t, tag, w.Header().Get("ETag"))
	require.Equal(t, 304, get("GET", "text/html", tag).Code)
	w = get("HEAD", pypiHTML, "")
	require.Equal(t, 200, w.Code)
	require.Equal(t, pypiHTML, w.Header().Get("Content-Type"))
	require.Empty(t, w.Body.String())
}

func cachePyPIWithMetadata(wheel []byte) string {
	sidecar := fmt.Sprintf(`"core-metadata":{"sha256":"%x"}`, sha256.Sum256([]byte(pypiTestMetadata)))
	return strings.Replace(cachePyPIJSON(pypiTestWheel, sha256.Sum256(wheel)), `"core-metadata":true`, sidecar, 1)
}

func TestCachePyPISidecar(t *testing.T) {
	repo := cacheMetadataFixture(t, "pypi")
	route, _ := repo.pypiCache("simple/demo-pkg/")
	wheel := pypiWheel(t)
	doc := cachePyPIWithMetadata(wheel)
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte(pypiTestMetadata)))
	plain := cachePyPIHTML(pypiTestWheel, sha256.Sum256(wheel))
	page := strings.Replace(plain, `data-core-metadata="true"`, `data-core-metadata="sha256=`+sum+`"`, 1)
	key := pypiFilePath("demo-pkg", pypiTestWheel) + ".metadata"
	for _, raw := range []string{doc, page, strings.Replace(doc, "core-metadata", "dist-info-metadata", 1), strings.Replace(page, "core-metadata", "dist-info-metadata", 1)} {
		idx, err := route.index([]byte(raw))
		require.NoError(t, err)
		require.Equal(t, cacheFile{path: "simple/demo-pkg/" + pypiTestWheel + ".metadata", digest: "sha256:" + sum}, idx.files[key])
		require.Contains(t, string(idx.data), `"core-metadata":{"sha256":"`+sum+`"}`)
		require.Contains(t, string(idx.data), `"dist-info-metadata":{"sha256":"`+sum+`"}`)
		html, err := repo.pypiCacheIndex("demo-pkg", []byte(raw), pypiHTML)
		require.NoError(t, err)
		require.Contains(t, string(html.data), `data-core-metadata="sha256=`+sum+`"`)
		require.Contains(t, string(html.data), `data-dist-info-metadata="sha256=`+sum+`"`)
	}
	for _, raw := range []string{
		strings.Replace(doc, sum, "f", 1),
		strings.Replace(doc, `"core-metadata":`, `"dist-info-metadata":false,"core-metadata":`, 1),
		strings.Replace(doc, `"core-metadata":`, `"core-metadata":true,"dist-info-metadata":`, 1),
		strings.Replace(doc, `"core-metadata":`, `"dist-info-metadata":{"sha256":"`+strings.Repeat("1", 64)+`"},"core-metadata":`, 1),
		strings.Replace(page, sum, "0", 1),
		strings.Replace(page, `data-core-metadata=`, `data-dist-info-metadata="true" data-core-metadata=`, 1),
	} {
		_, err := route.index([]byte(raw))
		require.ErrorIs(t, err, errIntegrity)
	}
	idx, err := route.index([]byte(plain))
	require.NoError(t, err)
	require.NotContains(t, idx.files, key)
}

func TestCachePyPISidecarIntegrity(t *testing.T) {
	wheel := pypiWheel(t)
	var attempts atomic.Int32
	root, stop := cacheTestServer(t, "pypi", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/simple/demo-pkg/":
			_, _ = io.WriteString(w, cachePyPIWithMetadata(wheel))
		case "/simple/demo-pkg/" + pypiTestWheel + ".metadata":
			if attempts.Add(1) == 1 {
				_, _ = io.WriteString(w, "corrupt")
			} else {
				_, _ = io.WriteString(w, pypiTestMetadata)
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			http.Error(w, "missing", 404)
		}
	}))
	key := root + pypiFilePath("demo-pkg", pypiTestWheel) + ".metadata"
	for i := range 3 {
		if i == 2 {
			stop()
		}
		res, err := http.Get(key)
		require.NoError(t, err)
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		require.NoError(t, err)
		if i == 0 {
			require.NotEqual(t, 200, res.StatusCode)
			require.NotContains(t, string(b), "corrupt")
			continue
		}
		require.Equal(t, 200, res.StatusCode)
		require.Equal(t, pypiTestMetadata, string(b))
	}
}
