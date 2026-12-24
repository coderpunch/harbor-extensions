// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func cacheMetadataFixture(t *testing.T, format string) repository {
	t.Helper()
	source, err := url.Parse("https://source.test/packages/")
	require.NoError(t, err)
	return repository{Format: format, Project: "demo", URL: "https://harbor.test/", Upstream: &upstream{URL: source.String(), base: source, assets: source}}
}

const (
	cacheNPMName    = "@scope/lib"
	cacheNPMTarball = "@scope/lib/-/lib-1.2.3.tgz"
)

func cacheNPMPackument(tarball string, sum [sha512.Size]byte) string {
	sri := "sha512-" + base64.StdEncoding.EncodeToString(sum[:])
	return fmt.Sprintf(`{"name":"@scope/lib","dist-tags":{"latest":"1.2.3"},"versions":{"1.2.3":{"name":"@scope/lib","version":"1.2.3","dist":{"tarball":%q,"integrity":%q,"other":"unsafe"},"os":["linux"],"dependencies":{}}}}`, tarball, sri)
}

func TestCacheNPM(t *testing.T) {
	repo := cacheMetadataFixture(t, "npm")
	route, ok := repo.npmCache(cacheNPMName)
	require.True(t, ok)
	require.Equal(t, npmInstallMedia, route.accept)
	asset := "https://source.test/packages/" + cacheNPMTarball
	sum := sha512.Sum512([]byte("test"))
	raw := cacheNPMPackument(asset, sum)
	idx, err := route.index([]byte(raw))
	require.NoError(t, err)
	require.Len(t, idx.files, 1)
	require.Equal(t, cacheFile{path: cacheNPMTarball, digest: fmt.Sprintf("sha512:%x", sum)}, idx.files[cacheNPMTarball])
	require.Contains(t, string(idx.data), repo.root()+cacheNPMTarball)
	require.Contains(t, string(idx.data), `"os":["linux"]`)
	require.NotContains(t, string(idx.data), "source.test")
	require.NotContains(t, string(idx.data), "unsafe")
	file, ok := repo.npmCache(cacheNPMTarball)
	require.True(t, ok)
	require.Equal(t, cacheNPMName, file.parent)
	for _, route := range []string{"-/user", "@scope", "@scope/lib/-/other-1.2.3.tgz", "@scope/lib/-/lib-latest.tgz", "lib/-/lib-1.0.0.tgz/secret"} {
		_, ok := repo.npmCache(route)
		require.False(t, ok, route)
	}
	for _, tc := range [][2]string{
		{asset, "https://elsewhere.test/" + cacheNPMTarball},
		{asset, "https://source.test/outside/" + cacheNPMTarball},
		{asset, "https://source.test/packages/-/users"},
		{asset, asset + "?key=secret"},
		{asset, asset + "#extra"},
		{"sha512-", "sha1-"},
		{`"integrity":`, `"integrity":"bad","integrity":`},
		{`"latest":"1.2.3"`, `"latest":"9.9.9"`},
		{`"dependencies":{}`, `"dependencies":{"bad":"https://elsewhere.test/x"}`},
		{`"version":"1.2.3"`, `"version":"1.2.4"`},
	} {
		_, err = route.index([]byte(strings.Replace(raw, tc[0], tc[1], 1)))
		require.ErrorIs(t, err, errIntegrity, tc[1])
	}
}

// No inherited npm configuration, auth or cache. The second install has a
// different HOME and no upstream server, so it has to come from Harbor.
func TestCacheNPMClient(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CLIENT_TESTS") != "1" {
		t.Skip("set HARBOR_PACKAGE_CLIENT_TESTS=1 for npm")
	}
	const manifest = `{"name":"@scope/lib","version":"1.2.3"}`
	var archive bytes.Buffer
	gz := gzip.NewWriter(&archive)
	tr := tar.NewWriter(gz)
	require.NoError(t, tr.WriteHeader(&tar.Header{Name: "package/package.json", Size: int64(len(manifest)), Mode: 0644}))
	_, err := io.WriteString(tr, manifest)
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	require.NoError(t, gz.Close())
	root, stop := cacheTestServer(t, "npm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.EscapedPath() {
		case "/@scope%2Flib":
			requireAccept := r.Header.Get("Accept")
			if requireAccept != npmInstallMedia {
				t.Errorf("unexpected npm Accept header %q", requireAccept)
			}
			w.Header().Set("Content-Type", npmInstallMedia)
			_, _ = io.WriteString(w, cacheNPMPackument("https://"+r.Host+"/"+cacheNPMTarball, sha512.Sum512(archive.Bytes())))
		case "/" + cacheNPMTarball:
			_, _ = w.Write(archive.Bytes())
		default:
			t.Errorf("unexpected npm path %q", r.URL.EscapedPath())
			w.WriteHeader(404)
		}
	}))
	for i := 0; i < 2; i++ {
		if i == 1 {
			stop()
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		cmd := exec.CommandContext(ctx, "npm", "install", "--no-update-notifier", "--no-audit", "--no-fund", "--ignore-scripts", "--fetch-retries=0", "--registry="+root, cacheNPMName+"@latest")
		cmd.Dir = t.TempDir()
		cmd.Env = []string{"HOME=" + cmd.Dir, "PATH=" + os.Getenv("PATH"), "npm_config_userconfig=/dev/null"}
		out, err := cmd.CombinedOutput()
		cancel()
		require.NoError(t, err, string(out))
		data, err := os.ReadFile(filepath.Join(cmd.Dir, "node_modules", cacheNPMName, "package.json"))
		require.NoError(t, err)
		require.JSONEq(t, manifest, string(data))
	}
}

// Direct tarball requests (for example from a lockfile) must validate the
// corresponding index before fetching. A failed digest cannot populate OCI.
func TestCacheNPMDirectDownload(t *testing.T) {
	const content = "verified package"
	var requests atomic.Int32
	root, stop := cacheTestServer(t, "npm", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			t.Error("forwarded client range")
		}
		switch r.URL.EscapedPath() {
		case "/@scope%2Flib":
			_, _ = io.WriteString(w, cacheNPMPackument("/"+cacheNPMTarball, sha512.Sum512([]byte(content))))
		case "/" + cacheNPMTarball:
			if requests.Add(1) == 1 {
				_, _ = io.WriteString(w, "bad package")
				return
			}
			_, _ = io.WriteString(w, content)
		default:
			t.Errorf("unexpected npm path %q", r.URL.EscapedPath())
			w.WriteHeader(404)
		}
	}))
	get := func(file string, status int, cacheState string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), "GET", root+file, nil)
		require.NoError(t, err)
		req.Header.Set("Range", "bytes=0-7")
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, status, resp.StatusCode)
		require.Equal(t, cacheState, resp.Header.Get("X-Harbor-Package-Cache"))
		return string(data)
	}
	require.NotContains(t, get(cacheNPMTarball, 502, ""), "bad")
	get("@scope/lib/-/lib-2.3.4.tgz", 404, "")
	require.Equal(t, "verified", get(cacheNPMTarball, 206, "miss"))
	stop()
	require.Equal(t, "verified", get(cacheNPMTarball, 206, "hit"))
	require.Equal(t, int32(2), requests.Load())
}
