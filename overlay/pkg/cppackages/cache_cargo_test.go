// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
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

const cacheCargoRecord = `{"name":"fixture","vers":"1.2.3","deps":[],"cksum":"%x","features":{},"yanked":false}`

func TestCacheCargo(t *testing.T) {
	repo := repository{URL: "https://harbor.test/", Format: "cargo", Project: "demo", Upstream: &upstream{AssetsURL: "https://static.crates.io/crates/"}}
	cfg, ok := repo.cargoCache("config.json")
	require.True(t, ok)
	require.JSONEq(t, `{"dl":"https://harbor.test/api/cp/v1/pkg/cargo/demo/crates","api":"https://harbor.test/api/cp/v1/pkg/cargo/demo","auth-required":true}`, string(cfg.local))
	const local = "crates/fixture/1.2.3/download"
	route, ok := repo.cargoCache(local)
	require.True(t, ok)
	require.Equal(t, "fi/xt/fixture", route.parent)
	metadata, ok := repo.cargoCache(route.parent)
	require.True(t, ok)
	digest := sha256.Sum256([]byte("object"))
	row := fmt.Sprintf(cacheCargoRecord, digest) + "\n"
	index, err := metadata.index([]byte(row))
	require.NoError(t, err)
	require.Equal(t, row, string(index.data))
	require.Equal(t, cacheFile{path: "fixture/fixture-1.2.3.crate", digest: fmt.Sprintf("sha256:%x", digest)}, index.files[local])
	for _, key := range []string{"", "api/v1/crates/new", "crates/fixture/1/download", "FI/XT/fixture", "crates/wrong.name/1.2.3/download"} {
		_, ok := repo.cargoCache(key)
		require.False(t, ok, key)
	}
	for _, bad := range []string{
		"",
		row + row,
		row + strings.Replace(row, "1.2.3", "1.2.3+meta", 1),
		strings.Replace(row, "fixture", "other", 1),
		strings.Replace(row, "1.2.3", "../escape", 1),
		strings.Replace(row, `"cksum":`, `"cksum":"bad","cksum":`, 1),
		strings.Replace(row, fmt.Sprintf("%x", digest), strings.Repeat("g", 64), 1),
		strings.Replace(row, `"deps":[]`, `"deps":[{"name":"other","req":"^1","registry":"https://remote.test/"}]`, 1),
	} {
		_, err := metadata.index([]byte(bad))
		require.ErrorIs(t, err, errIntegrity, bad)
	}
}

// A direct download still requires a matching index row. Failed integrity
// checks must not populate the immutable cache or leak any partial content.
func TestCacheCargoDownload(t *testing.T) {
	crate := cargoTestArchive(t, "fixture", "1.2.3", "src/lib.rs")
	var downloads atomic.Int32
	root, stop := cacheTestServer(t, "cargo", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fi/xt/fixture":
			fmt.Fprintf(w, cacheCargoRecord+"\n", sha256.Sum256(crate))
		case "/crates/fixture/1.2.3/download":
			if downloads.Add(1) == 1 {
				_, _ = io.WriteString(w, "corrupt payload")
				return
			}
			_, _ = w.Write(crate)
		default:
			t.Errorf("unexpected upstream request %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	fetch := func(version string, status int) {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, root+"crates/fixture/"+version+"/download", nil)
		require.NoError(t, err)
		resp, err := http.DefaultClient.Do(r)
		require.NoError(t, err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		require.Equal(t, status, resp.StatusCode)
		if status == 200 {
			require.Equal(t, crate, data)
		} else {
			require.NotContains(t, string(data), "corrupt payload")
		}
	}
	fetch("2.0.0", 404)
	fetch("1.2.3", 502)
	fetch("1.2.3", 200)
	stop()
	fetch("1.2.3", 200)
	require.Equal(t, int32(2), downloads.Load())
}

func TestCacheCargoClient(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CARGO_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_CARGO_TEST=1 with cargo and rustc installed")
	}
	crate := cargoTestArchive(t, "fixture", "1.2.3", "src/lib.rs")
	root, stop := cacheTestServer(t, "cargo", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/fi/xt/fixture":
			fmt.Fprintf(w, cacheCargoRecord+"\n", sha256.Sum256(crate))
		case "/crates/fixture/1.2.3/download":
			_, _ = w.Write(crate)
		default:
			http.NotFound(w, r)
		}
	}))
	// Each run resolves the registry from scratch, including the sparse index.
	fetch := func() {
		dir := t.TempDir()
		for dest, contents := range map[string]string{
			"Cargo.toml": `[package]
name="app"
version="0.1.0"
edition="2021"
[dependencies]
fixture={version="=1.2.3",registry="gateway"}
`,
			"src/lib.rs":             "",
			"cargo/config.toml":      fmt.Sprintf("[registries.gateway]\nindex=%q\ncredential-provider=\"cargo:token\"\n[net]\nretry=0\n", "sparse+"+root),
			"cargo/credentials.toml": "[registries.gateway]\ntoken=\"Basic Zm9vOmJhcg==\"\n",
		} {
			name := filepath.Join(dir, dest)
			require.NoError(t, os.MkdirAll(filepath.Dir(name), 0700))
			require.NoError(t, os.WriteFile(name, []byte(contents), 0600))
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "cargo", "fetch")
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "CARGO_HOME=" + filepath.Join(dir, "cargo"), "LD_LIBRARY_PATH=" + os.Getenv("LD_LIBRARY_PATH")}
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, string(output))
		owner := exec.CommandContext(ctx, "cargo", "owner", "--registry", "gateway", "--list", "fixture")
		owner.Dir, owner.Env = dir, cmd.Env
		list, err := owner.CombinedOutput()
		require.NoError(t, err, string(list))
		require.Contains(t, string(list), "harbor:demo")
		cached, err := filepath.Glob(filepath.Join(dir, "cargo/registry/cache/*/fixture-1.2.3.crate"))
		require.NoError(t, err)
		require.Len(t, cached, 1)
		saved, err := os.ReadFile(cached[0])
		require.NoError(t, err)
		require.Equal(t, crate, saved)
	}
	fetch()
	stop()
	fetch()
}
