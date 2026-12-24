// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCacheTreeRejectsUnknownRoutes(t *testing.T) {
	for format, paths := range map[string][]string{
		"go": {
			"example.org/foo/@v/v1.0.0.zip/", "example.org/foo/@v/v1.0.0.zip.sig",
			"example.org/foo/@v/main.mod", "example.org/@v/../v1.0.0.zip",
			"example.org/!Bad/@v/list", "example.org/foo/.git/config", "sumdb/sum.golang.org/supported",
		},
		"maven": {
			"settings.xml", "org/foo/bar.jar", "org/example/foo/1.0/bar-1.0.jar",
			"org/example/foo/1.0/foo-2.0.jar", "org/foo/1/foo-1.xml", "org/foo/1/foo-1.jar.sha1.sha1",
			"org/foo/1.0-SNAPSHOT/foo-1.0-SNAPSHOT.jar", "org/foo/1/foo-1.jar/../maven-metadata.xml",
		},
		"homebrew": {
			"credentials.json", "api/credentials.json", "formula/../bottles.json",
			"api/formula/test.rb", "bottles/other.tar.gz", "arbitrary/foo--1.0.all.bottle.tar.gz",
		},
	} {
		for _, name := range paths {
			_, ok := (repository{Format: format}).treeCache(name)
			require.False(t, ok, name)
		}
	}
}

func TestCacheTreeMetadata(t *testing.T) {
	for _, tc := range []struct{ format, name, good, bad string }{
		{"go", "example.org/!foo/bar/@v/list", "v1.0.0\nv1.0.1-rc.1\n", "identity required"},
		{"go", "example.org/!foo/bar/@latest", `{"Version":"v1.0.0"}`, `{"Version":"main"}`},
		{"maven", "org/example/foo/maven-metadata.xml", "<metadata/>", "<html/>"},
		{"maven", "org/example/foo/maven-metadata.xml.sha256", strings.Repeat("a", 64) + "\n", strings.Repeat("q", 64)},
		{"homebrew", "api/formula.jws.json", ` {"payload":"abc","signatures":[{"signature":"xyz"}]} `, `{"payload":"abc"}`},
		{"homebrew", "api/formula/library@3.json", `{"name":"library@3"}`, "not json"},
		{"homebrew", "bottles.json", "[]", "null"},
	} {
		route, ok := (repository{Format: tc.format}).treeCache(tc.name)
		require.True(t, ok, tc.name)
		require.NotNil(t, route.index)
		index, err := route.index([]byte(tc.good))
		require.NoError(t, err)
		require.Equal(t, tc.good, string(index.data))
		_, err = route.index([]byte(tc.bad))
		require.ErrorIs(t, err, errIntegrity)
	}
}

func TestCacheTreePayloads(t *testing.T) {
	for _, tc := range []struct{ format, name, good string }{
		{"go", "example.org/foo/@v/v1.0.0-!rc.1.info", `{"Version":"v1.0.0-Rc.1"}`},
		{"go", "example.org/foo/@v/v2.0.0+incompatible.mod", "module example.org/foo\n"},
		{"go", "example.org/foo/@v/v1.0.0.zip", "PK\x03\x04zip"},
		{"maven", "org/example/foo/1.0/foo-1.0-sources.jar", "PK\x03\x04jar"},
		{"maven", "org/example/foo/1.0-SNAPSHOT/foo-1.0-20260601.102030-1.jar", "PK\x03\x04jar"},
		{"maven", "org/example/foo/1.0/foo-1.0.pom", "<project/>"},
		{"maven", "org/example/foo/1.0/foo-1.0.pom.sha1", strings.Repeat("0", 40)},
		{"homebrew", "foo--1.0.arm64_sonoma.bottle.tar.gz", "\x1f\x8b\x08gzip"},
		{"homebrew", "fixture-1.2.3.x86_64_linux.bottle.tar.gz", "\x1f\x8b\x08gzip"},
		{"homebrew", "bottles/foo--1.0.x86_64_linux.bottle.1.tar.gz", "\x1f\x8b\x08gzip"},
	} {
		route, ok := (repository{Format: tc.format}).treeCache(tc.name)
		require.True(t, ok, tc.name)
		require.Nil(t, route.index)
		require.NotNil(t, route.validate)
		check := func(data string) error {
			f, err := os.Open(file(t, data))
			require.NoError(t, err)
			defer f.Close()
			return route.validate(f, int64(len(data)))
		}
		require.NoError(t, check(tc.good), tc.name)
		require.ErrorIs(t, check("<html>login</html>"), errIntegrity, tc.name)
	}
}

// Both runs use empty local caches. The second has no upstream and must
// download from the OCI store over the gateway again.
func runTreeClient(t *testing.T, name string, args, env []string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = t.TempDir()
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + cmd.Dir}, env...)
	output, err := cmd.CombinedOutput()
	require.NoError(t, err, string(output))
	return string(output)
}

func TestCacheGoClient(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_GO_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_GO_TEST=1 for go mod download")
	}
	const mod = "module example.org/fixture\n"
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, data := range map[string]string{"go.mod": mod, "fixture.go": "package fixture\n"} {
		f, err := z.Create("example.org/fixture@v1.2.3/" + name)
		require.NoError(t, err)
		_, err = io.WriteString(f, data)
		require.NoError(t, err)
	}
	require.NoError(t, z.Close())
	var downloads atomic.Int32
	root, stop := cacheTestServer(t, "go", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.org/fixture/@v/v1.2.3.info":
			_, _ = io.WriteString(w, `{"Version":"v1.2.3","Time":"2026-01-01T00:00:00Z"}`)
		case "/example.org/fixture/@v/v1.2.3.mod":
			_, _ = io.WriteString(w, mod)
		case "/example.org/fixture/@v/v1.2.3.zip":
			downloads.Add(1)
			_, _ = w.Write(buf.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	for i := range 2 {
		if i == 1 {
			stop()
		}
		got := runTreeClient(t, "go", []string{"mod", "download", "-json", "example.org/fixture@v1.2.3"},
			[]string{"GOPROXY=" + root, "GOENV=off", "GOTOOLCHAIN=local", "GONOSUMDB=example.org/fixture", "GOAUTH=off"})
		require.Contains(t, got, `"Sum": "h1:`)
		require.EqualValues(t, 1, downloads.Load())
	}
}

func TestCacheMavenClient(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_MAVEN_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_MAVEN_TEST=1 for mvn validate")
	}
	const (
		projectStart = `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>`
		coords       = "<groupId>org.example</groupId><artifactId>fixture</artifactId><version>1.2.3</version>"
		pom          = projectStart + coords + "<packaging>pom</packaging></project>"
		remote       = "/org/example/fixture/1.2.3/fixture-1.2.3.pom"
	)
	var downloads atomic.Int32
	root, stop := cacheTestServer(t, "maven", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case remote:
			downloads.Add(1)
			_, _ = io.WriteString(w, pom)
		case remote + ".sha1":
			_, _ = fmt.Fprintf(w, "%x", sha1.Sum([]byte(pom)))
		default:
			http.NotFound(w, r)
		}
	}))
	settings := file(t, "<settings><mirrors><mirror><id>demo</id><mirrorOf>*</mirrorOf><url>"+root+"</url></mirror></mirrors></settings>")
	child := file(t, projectStart+"<parent>"+coords+"<relativePath/></parent><artifactId>client</artifactId></project>")
	for i := range 2 {
		if i == 1 {
			stop()
		}
		local := t.TempDir()
		runTreeClient(t, "mvn", []string{"-B", "-ntp", "-C", "-s", settings, "-f", child, "-Dmaven.repo.local=" + local, "validate"},
			[]string{"JAVA_HOME=" + os.Getenv("JAVA_HOME"), "MAVEN_SKIP_RC=1"})
		data, err := os.ReadFile(filepath.Join(local, remote))
		require.NoError(t, err)
		require.Equal(t, pom, string(data))
		require.EqualValues(t, 1, downloads.Load())
	}
}

// A static Homebrew bottle tree is read without needing brew installed.
// The client follows the operator-configured path and checks the bytes.
func TestCacheHomebrew(t *testing.T) {
	const name = "fixture--1.2.3.x86_64_linux.bottle.tar.gz"
	var bottle bytes.Buffer
	gz := gzip.NewWriter(&bottle)
	tw := tar.NewWriter(gz)
	require.NoError(t, tw.WriteHeader(&tar.Header{Name: "fixture/1.2.3/bin/fixture", Mode: 0755}))
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	manifest := fmt.Sprintf(`{"bottle":{"stable":{"files":{"x86_64_linux":{"sha256":"%x"}}}}}`, sha256.Sum256(bottle.Bytes()))
	var requests atomic.Int32
	root, stop := cacheTestServer(t, "homebrew", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/api/formula/fixture.json":
			_, _ = io.WriteString(w, manifest)
		case "/bottles/" + name:
			_, _ = w.Write(bottle.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	for i := range 2 {
		if i == 1 {
			stop()
		}
		for path, expected := range map[string]string{"api/formula/fixture.json": manifest, "bottles/" + name: bottle.String()} {
			req, err := http.NewRequestWithContext(t.Context(), "GET", root+path, nil)
			require.NoError(t, err)
			res, err := http.DefaultClient.Do(req)
			require.NoError(t, err)
			data, err := io.ReadAll(res.Body)
			res.Body.Close()
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, res.StatusCode)
			require.Equal(t, expected, string(data))
			require.Equal(t, []string{"miss", "hit"}[i], res.Header.Get("X-Harbor-Package-Cache"))
		}
		require.EqualValues(t, 2, requests.Load())
	}
}
