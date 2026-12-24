// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func cachePyPIJSON(source string, sum [sha256.Size]byte) string {
	return fmt.Sprintf(`{"meta":{"api-version":"1.4"},"name":"Demo_Pkg","files":[{"filename":%q,"url":%q,"hashes":{"sha256":"%x"},"requires-python":">=3","yanked":false,"provenance":"unsafe","core-metadata":true}]}`, pypiTestWheel, source, sum)
}

func TestCachePyPI(t *testing.T) {
	repo := cacheMetadataFixture(t, "pypi")
	route, ok := repo.pypiCache("simple/Demo_Pkg")
	require.True(t, ok)
	require.Equal(t, pypiAccept, route.accept)
	require.Equal(t, "simple/demo-pkg/", route.path)
	file, ok := repo.pypiCache("packages/demo-pkg/" + pypiTestWheel)
	require.True(t, ok)
	require.Equal(t, route.path, file.parent)
	_, ok = repo.pypiCache("packages/demo-pkg/demo-pkg-1.0.0.tar.gz")
	require.True(t, ok)
	for _, p := range []string{"simple/", "simple/demo/other", "packages/other/" + pypiTestWheel, "packages/demo-pkg/nope-1.0.zip", "packages/demo-pkg/latest"} {
		_, ok := repo.pypiCache(p)
		require.False(t, ok, p)
	}
	sum := sha256.Sum256(pypiWheel(t))
	raw := cachePyPIJSON(pypiTestWheel, sum)
	idx, err := route.index([]byte(raw))
	require.NoError(t, err)
	key := pypiFilePath("demo-pkg", pypiTestWheel)
	require.Equal(t, cacheFile{path: route.path + pypiTestWheel, digest: fmt.Sprintf("sha256:%x", sum)}, idx.files[key])
	require.Contains(t, string(idx.data), repo.root()+key)
	require.NotContains(t, string(idx.data), "unsafe")
	require.NotContains(t, string(idx.data), "core-metadata")
	for _, tc := range [][2]string{
		{`"url":"`, `"url":"https://untrusted.test/packages/`},
		{`"url":"`, `"url":"/packages/admin/`},
		{`"url":"`, `"url":"other-`},
		{`"sha256":"`, `"sha256":"foo`},
		{`"sha256":`, `"sha256":"foo","sha256":`},
		{`"Demo_Pkg"`, `"other"`},
		{`"1.4"`, `"2.0"`},
		{`"yanked":false`, `"yanked":{}`},
	} {
		_, err = route.index([]byte(strings.Replace(raw, tc[0], tc[1], 1)))
		require.ErrorIs(t, err, errIntegrity, tc[1])
	}
	assets, err := url.Parse("https://files.test/packages/")
	require.NoError(t, err)
	repo.Upstream.assets = assets
	repo.Upstream.AssetsURL = assets.String()
	source := assets.String() + "ab/cd/" + pypiTestWheel
	raw = cachePyPIJSON(source+fmt.Sprintf("#sha256=%x", sum), sum)
	idx, err = route.index([]byte(strings.Replace(raw, `"yanked":false`, `"yanked":"withdrawn"`, 1)))
	require.NoError(t, err)
	require.Equal(t, "ab/cd/"+pypiTestWheel, idx.files[key].path)
	require.Contains(t, string(idx.data), `"yanked":"withdrawn"`)
	require.NotContains(t, string(idx.data), "files.test")
	_, err = route.index([]byte(cachePyPIJSON(source+"#sha256=bad", sum)))
	require.ErrorIs(t, err, errIntegrity)
}

func TestCachePyPIClient(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CLIENT_TESTS") != "1" {
		t.Skip("set HARBOR_PACKAGE_CLIENT_TESTS=1 for pip")
	}
	for _, media := range []string{pypiMedia, "text/html"} {
		t.Run(media, func(t *testing.T) { cachePyPIClient(t, media) })
	}
}

func cachePyPIClient(t *testing.T, media string) {
	wheel := pypiWheel(t)
	root, stop := cacheTestServer(t, "pypi", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/simple/demo-pkg/":
			if r.Header.Get("Accept") != pypiAccept {
				t.Errorf("unexpected PyPI Accept header %q", r.Header.Get("Accept"))
			}
			w.Header().Set("Content-Type", media)
			if media == pypiMedia {
				_, _ = io.WriteString(w, cachePyPIWithMetadata(wheel))
			} else {
				_, _ = io.WriteString(w, cachePyPIHTML(pypiTestWheel, sha256.Sum256(wheel)))
			}
		case "/simple/demo-pkg/" + pypiTestWheel + ".metadata":
			_, _ = io.WriteString(w, pypiTestMetadata)
		case "/simple/demo-pkg/" + pypiTestWheel:
			_, _ = w.Write(wheel)
		default:
			t.Errorf("unexpected PyPI path %q", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	for i := 0; i < 2; i++ {
		if i == 1 {
			stop()
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		cmd := exec.CommandContext(ctx, "python3", "-m", "pip", "--disable-pip-version-check", "--no-input", "--retries", "0", "download", "--no-deps", "--no-cache-dir", "--only-binary=:all:", "--index-url", root+"simple/", "demo-pkg==1.2.3")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"HOME=" + cmd.Dir, "PATH=" + os.Getenv("PATH"), "PIP_CONFIG_FILE=/dev/null"}
		out, err := cmd.CombinedOutput()
		cancel()
		require.NoError(t, err, string(out))
		data, err := os.ReadFile(filepath.Join(cmd.Dir, pypiTestWheel))
		require.NoError(t, err)
		require.Equal(t, wheel, data)
	}
}
