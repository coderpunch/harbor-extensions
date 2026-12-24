// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common/rbac"
)

func brewTestIndex(digest string) string {
	return fmt.Sprintf(`{"schemaVersion":2,"manifests":[{
	"mediaType":"application/vnd.oci.image.manifest.v1+json","size":256,
	"digest":"sha256:%s",
	"annotations":{"org.opencontainers.image.ref.name":"1.2.3.x86_64_linux",
	"sh.brew.bottle.digest":"%s","sh.brew.tab":"{}"}}]}`, strings.Repeat("b", 64), digest)
}

func TestCacheBrewOCIRoutes(t *testing.T) {
	const image = "v2/homebrew/core/fixture/1/"
	digest := strings.Repeat("a", 64)
	blob := image + "blobs/sha256:" + digest
	repo := repository{Format: "homebrew", Storage: "harbor", Upstream: &upstream{}}
	for _, bad := range []string{
		blob + "/", blob + "0", strings.ToUpper(blob), "other/" + blob,
		image + "blobs/sha256%3A" + digest, image + "blobs/sha512:" + digest,
		image + "tokens", image + "tags/list", image + "manifests/../1",
		"v2/homebrew/core/foo/extra/sub/manifests/one",
		"v2/homebrew/other/foo/manifests/one", "v2/homebrew/core/../manifests/one",
	} {
		_, ok := repo.cacheRoute(bad)
		require.False(t, ok, bad)
	}
	route, ok := repo.cacheRoute(blob)
	require.True(t, ok)
	require.Equal(t, "sha256:"+digest, route.digest)
	for _, path := range []string{image + "manifests/1.2.3-1", "v2/homebrew/core/foo-x/5.3/manifests/1.0_3",
		"v2/homebrew/core/foo/manifests/1.0"} {
		route, ok = repo.cacheRoute(path)
		require.True(t, ok, path)
		require.Equal(t, brewIndexMedia, route.accept)
	}
	good := brewTestIndex(digest)
	for _, bad := range []string{
		"{}", "[]", "null", good + "truncated", strings.Replace(good, digest, "invalid", 1),
		strings.Replace(good, `"schemaVersion":2`, `"schemaVersion":1`, 1),
		strings.Replace(good, `"{}"`, `"null"`, 1),
		strings.Replace(good, "sh.brew.tab", "no-tab", 1),
		strings.Replace(good, "sh.brew.bottle.digest", "no-bottle", 1),
	} {
		_, err := route.index([]byte(bad))
		require.ErrorIs(t, err, errIntegrity)
	}
	// Digest paths still pass through native project authentication and
	// authorization. Do not broaden the generic path grammar for a colon.
	require.False(t, validPath(blob))
	require.False(t, (repository{Format: "homebrew"}).validCachePath(blob))
	require.False(t, (repository{Format: "go", Upstream: &upstream{}}).validCachePath(blob))
	require.True(t, repo.validCachePath(blob))
	w := httptest.NewRecorder()
	repo.Project, repo.ID = "demo", 7
	repos := repositories{"homebrew/demo": repo}
	repos.serve(w, request("GET", "homebrew/demo/"+blob, rbac.ActionPush), findProject, nil)
	require.Equal(t, http.StatusForbidden, w.Code)
}

func TestCacheBrewOCIIntegrity(t *testing.T) {
	const image = "v2/homebrew/core/fixture/1/"
	const manifest = image + "manifests/1.2.3"
	var bottle bytes.Buffer
	gz := gzip.NewWriter(&bottle)
	_, err := io.WriteString(gz, "test payload")
	require.NoError(t, err)
	require.NoError(t, gz.Close())
	digest := fmt.Sprintf("%x", sha256.Sum256(bottle.Bytes()))
	blob := image + "blobs/sha256:" + digest
	index := brewTestIndex(digest)
	var calls atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + manifest:
			if r.Header.Get("Accept") != brewIndexMedia {
				t.Error("missing OCI index content negotiation")
			}
			_, _ = io.WriteString(w, index)
		case "/" + blob:
			_, _ = w.Write(bottle.Bytes())
			if calls.Add(1) == 1 {
				_, _ = io.WriteString(w, "wrong digest")
			}
		default:
			t.Errorf("unexpected Homebrew request to %q", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer source.Close()
	repo := repository{Format: "homebrew", Project: "demo", ID: 7, Storage: "harbor", Upstream: &upstream{URL: source.URL + "/"}}
	require.NoError(t, repo.configureCache())
	store := cacheTestStore(t)
	get := func(name string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		repo.serveCache(w, httptest.NewRequest("GET", "/", nil), name, store, cacheUnlocked, source.Client().Transport)
		return w
	}
	require.Equal(t, 502, get(blob).Code)
	_, err = store.info(t.Context(), repo.cachePrefix()+blob)
	require.ErrorIs(t, err, errMissing)
	for _, status := range []string{"miss", "hit"} {
		if status == "hit" {
			source.Close()
		}
		for _, item := range []struct{ name, media, body string }{
			{manifest, brewIndexMedia, index}, {blob, "application/gzip", bottle.String()},
		} {
			w := get(item.name)
			require.Equal(t, 200, w.Code)
			require.Equal(t, status, w.Header().Get("X-Harbor-Package-Cache"))
			require.Equal(t, item.media, w.Header().Get("Content-Type"))
			require.Equal(t, item.body, w.Body.String())
		}
	}
	require.EqualValues(t, 2, calls.Load())
	// A registry writer cannot substitute a different tagged object for the
	// digest in the URL. Reject the mismatch even while the mirror is down.
	other := image + "blobs/sha256:" + strings.Repeat("c", 64)
	require.NoError(t, store.Save(t.Context(), repo.cachePrefix()+other, bottle.Bytes(), false))
	require.Equal(t, 502, get(other).Code)
}
