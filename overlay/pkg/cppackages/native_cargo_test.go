// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/stretchr/testify/require"
)

type cargoTestStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func (s *cargoTestStore) Load(_ context.Context, key string, max int64) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.data[key]
	if !ok {
		return nil, errMissing
	}
	if int64(len(b)) > max {
		return nil, errIntegrity
	}
	return bytes.Clone(b), nil
}

func (s *cargoTestStore) Save(_ context.Context, key string, value []byte, replace bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if replace != strings.HasPrefix(key, ".meta/") {
		return errIntegrity
	}
	if _, ok := s.data[key]; ok && !replace {
		return errConflict
	}
	s.data[key] = bytes.Clone(value)
	return nil
}

func cargoTestArchive(t *testing.T, name, version, source string) []byte {
	t.Helper()
	var output bytes.Buffer
	gzipWriter := gzip.NewWriter(&output)
	writer := tar.NewWriter(gzipWriter)
	for suffix, content := range map[string]string{
		"Cargo.toml": fmt.Sprintf("[package]\nname=%q\nversion=%q\n", name, version),
		source:       "pub fn test() {}\n",
	} {
		h := tar.Header{Name: name + "-" + version + "/" + suffix, Mode: 0644, Size: int64(len(content))}
		require.NoError(t, writer.WriteHeader(&h))
		_, err := io.WriteString(writer, content)
		require.NoError(t, err)
	}
	require.NoError(t, writer.Close())
	require.NoError(t, gzipWriter.Close())
	return output.Bytes()
}

func cargoTestPayload(meta string, crate []byte) []byte {
	var b bytes.Buffer
	for _, frame := range [][]byte{[]byte(meta), crate} {
		b.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(frame))))
		b.Write(frame)
	}
	return b.Bytes()
}

func cargoTestRequest(t *testing.T, s packageStore, method, suffix string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "https://wrong.example/"+suffix, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	w := httptest.NewRecorder()
	require.True(t, serveCargo(w, req, suffix, "https://registry.test/api/cp/v1/pkg/cargo/demo/", s))
	return w
}

func TestCargoPublication(t *testing.T) {
	s := &cargoTestStore{data: map[string][]byte{}}
	config := cargoTestRequest(t, s, "GET", "config.json", nil)
	require.JSONEq(t, `{"api":"https://registry.test/api/cp/v1/pkg/cargo/demo","dl":"https://registry.test/api/cp/v1/pkg/cargo/demo/crates","auth-required":true}`, config.Body.String())
	archive := cargoTestArchive(t, "Fixture", "1.2.3", "src/lib.rs")
	raw := `{"name":"Fixture","vers":"1.2.3","deps":[{"name":"base","explicit_name_in_toml":"alias","version_req":"^1","optional":true,"default_features":false}],"features":{"demo":["dep:alias"]},"readme":"ok"}`
	body := cargoTestPayload(raw, archive)
	const publish = "api/v1/crates/new"
	seeded := &cargoTestStore{data: map[string][]byte{"fi/xt/fixture": []byte("seeded index")}}
	require.Equal(t, 409, cargoTestRequest(t, seeded, "PUT", publish, body).Code)
	require.Len(t, seeded.data, 1)
	require.Equal(t, 200, cargoTestRequest(t, s, "PUT", publish, body).Code)
	require.Equal(t, archive, s.data["crates/Fixture/1.2.3/download"])
	index := cargoTestRequest(t, s, "GET", "fi/xt/fixture", nil)
	var entry cargoEntry
	require.NoError(t, json.Unmarshal(index.Body.Bytes(), &entry))
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(archive)), entry.Checksum)
	require.Equal(t, "1.2.3", entry.Version)
	require.Len(t, entry.Deps, 1)
	require.Equal(t, "base", entry.Deps[0].Package)
	require.Equal(t, "alias", entry.Deps[0].Name)
	require.Equal(t, "^1", entry.Deps[0].Req)
	require.False(t, entry.Deps[0].Default)
	require.Equal(t, []string{"dep:alias"}, entry.Features2["demo"])
	head := cargoTestRequest(t, s, "HEAD", "fi/xt/fixture", nil)
	require.Empty(t, head.Body.String())
	require.Equal(t, index.Header().Get("ETag"), head.Header().Get("ETag"))
	rangeReq := httptest.NewRequest("GET", "/fi/xt/fixture", nil)
	rangeReq.Header.Set("Range", "bytes=0-50")
	rangeResp := httptest.NewRecorder()
	require.True(t, serveCargo(rangeResp, rangeReq, "fi/xt/fixture", "https://registry.test/", s))
	require.Equal(t, 206, rangeResp.Code)
	require.Equal(t, index.Body.Bytes()[:51], rangeResp.Body.Bytes())
	require.Equal(t, 409, cargoTestRequest(t, s, "PUT", publish, body).Code)
	for _, version := range []string{"1.2.3+different", "1.3.0"} {
		payload := cargoTestPayload(strings.Replace(raw, "1.2.3", version, 1), cargoTestArchive(t, "Fixture", version, "src/lib.rs"))
		code := cargoTestRequest(t, s, "PUT", publish, payload).Code
		if version == "1.3.0" {
			require.Equal(t, 200, code)
		} else {
			require.Equal(t, 409, code)
		}
	}
	rows := cargoTestRequest(t, s, "GET", "fi/xt/fixture", nil)
	require.Equal(t, 2, bytes.Count(rows.Body.Bytes(), []byte("\n")))
	require.True(t, bytes.HasPrefix(rows.Body.Bytes(), index.Body.Bytes()))
	for name, expected := range map[string]string{"A": "1/a", "ab": "2/ab", "abc": "3/a/abc", "ABCD": "ab/cd/abcd"} {
		require.Equal(t, expected, cargoIndexPath(name))
	}
}

func TestCargoInvalidPublication(t *testing.T) {
	s := &cargoTestStore{data: map[string][]byte{}}
	archive := cargoTestArchive(t, "example", "1.2.3", "src/lib.rs")
	const meta = `{"name":"example","vers":"1.2.3"}`
	body := cargoTestPayload(meta, archive)
	for name, data := range map[string][]byte{
		"oversize metadata":  binary.LittleEndian.AppendUint32(nil, cargoMaxMetadata+1),
		"truncated data":     body[:len(body)-1],
		"extra data":         append(bytes.Clone(body), 1),
		"corrupt gzip":       cargoTestPayload(meta, archive[:len(archive)-1]),
		"traversal":          cargoTestPayload(meta, cargoTestArchive(t, "example", "1.2.3", "../other")),
		"different manifest": cargoTestPayload(meta, cargoTestArchive(t, "example", "1.2.4", "src/lib.rs")),
		"invalid version":    cargoTestPayload(`{"name":"example","vers":"1.2"}`, archive),
		"duplicate field":    cargoTestPayload(`{"name":"example","name":"example","vers":"1.2.3"}`, archive),
		"untrusted registry": cargoTestPayload(`{"name":"example","vers":"1.2.3","deps":[{"name":"other","version_req":"1","registry":"https://example.net"}]}`, archive),
	} {
		w := cargoTestRequest(t, s, "PUT", "api/v1/crates/new", data)
		require.Equal(t, 400, w.Code, name)
		require.Empty(t, s.data)
	}
}

// Optional loopback test with Cargo's actual sparse registry client.
func TestCargoClient(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CARGO_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_CARGO_TEST=1 with cargo and rustc installed")
	}
	// Use the production storage client against a private OCI distribution
	// endpoint. The only substitutes are the auth and lease providers.
	const repoName = "demo/cp-packages/cargo"
	const serviceAuth = "Basic c2VydmljZTp0ZXN0"
	distribution := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != serviceAuth || !strings.HasPrefix(r.URL.Path, "/v2/"+repoName+"/") {
			t.Error("invalid package repository request")
			w.WriteHeader(403)
			return
		}
		distribution.ServeHTTP(w, r)
	}))
	defer server.Close()
	backendURL, err := url.Parse(server.URL + "/")
	require.NoError(t, err)
	store := nativeStore{repo: repoName, registry: &registryClient{base: backendURL, authorization: serviceAuth, transport: server.Client().Transport}}
	const route = "/api/cp/v1/pkg/cargo/demo/"
	srv := httptest.NewUnstartedServer(nil)
	repo := repository{URL: "https://" + srv.Listener.Addr().String() + "/", Format: "cargo", Project: "demo", ID: 7, Publish: true}
	base := strings.TrimSuffix(repo.URL, "/") + route
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "foo" || p != "bar" {
			w.WriteHeader(401)
			return
		}
		if !strings.HasPrefix(r.URL.Path, route) {
			http.NotFound(w, r)
			return
		}
		suffix := strings.TrimPrefix(r.URL.Path, route)
		// The standalone OCI server has no Harbor PostgreSQL catalog.
		// Substitute candidate names only. Load actual indexes through OCI.
		if suffix == cargoSearchPath && cargoSearchQuery(r, suffix) {
			repo.serveCargoAPI(w, r, suffix, store, func(_ context.Context, _ repository, term string) ([]string, error) {
				if term != "fixture" {
					t.Errorf("unexpected term: %q", term)
				}
				return []string{"fixture", "fixture2"}, nil
			})
			return
		}
		repo.serveNative(w, r, suffix, false, store, func(context.Context, string) (func(), error) { return func() {}, nil })
	})
	srv.StartTLS()
	defer srv.Close()
	dir := t.TempDir()
	put := func(name, content string) {
		full := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0700))
		require.NoError(t, os.WriteFile(full, []byte(content), 0600))
	}
	put("cert.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	put("cargo/config.toml", fmt.Sprintf("[registries.gateway]\nindex=%q\ncredential-provider=\"cargo:token\"\n[http]\ncainfo=%q\n[net]\nretry=0\n", "sparse+"+base, filepath.Join(dir, "cert.pem")))
	put("cargo/credentials.toml", "[registries.gateway]\ntoken=\"Basic Zm9vOmJhcg==\"\n")
	put("publisher/Cargo.toml", "[package]\nname=\"fixture\"\nversion=\"1.2.3\"\nedition=\"2021\"\n")
	put("publisher/src/lib.rs", "pub fn test() {}\n")
	// A second crate exercises alias conversion and feature schema v2 before a
	// fresh Cargo resolution of the transitive dependency from the sparse index.
	put("publisher2/Cargo.toml", `[package]
name = "fixture2"
version = "1.3.0"
edition = "2021"
[dependencies]
alias = { package = "fixture", optional = true, version = "=1.2.3", registry = "gateway" }
[features]
extra = ["dep:alias"]
`)
	put("publisher2/src/lib.rs", "pub fn test() {}\n")
	put("reader/Cargo.toml", `[package]
name = "reader"
version = "1.0.0"
edition = "2021"
[dependencies]
fixture2 = { version = "=1.3.0", registry = "gateway", features = ["extra"] }
`)
	put("reader/src/main.rs", "fn main() {}\n")
	cargo := func(sub string, args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "cargo", args...)
		cmd.Dir = filepath.Join(dir, sub)
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "CARGO_HOME=" + filepath.Join(dir, "cargo"), "LD_LIBRARY_PATH=" + os.Getenv("LD_LIBRARY_PATH")}
		return cmd.CombinedOutput()
	}
	run := func(sub string, args ...string) {
		t.Helper()
		output, err := cargo(sub, args...)
		require.NoError(t, err, string(output))
	}
	run("publisher", "publish", "--registry", "gateway", "--no-verify", "--allow-dirty")
	run("publisher2", "publish", "--registry", "gateway", "--no-verify", "--allow-dirty")
	run("reader", "fetch")
	results, err := cargo("reader", "search", "fixture", "--registry", "gateway", "--limit", "1")
	require.NoError(t, err, string(results))
	require.Contains(t, string(results), `fixture = "1.2.3"`)
	require.NotContains(t, string(results), `fixture2 =`)
	owners, err := cargo("reader", "owner", "--list", "fixture", "--registry", "gateway")
	require.NoError(t, err, string(owners))
	require.Contains(t, string(owners), "harbor:demo")
	cached, err := filepath.Glob(filepath.Join(dir, "cargo/registry/cache/*/fixture-1.2.3.crate"))
	require.NoError(t, err)
	require.Len(t, cached, 1)
	data, err := os.ReadFile(cached[0])
	require.NoError(t, err)
	saved, err := store.Load(t.Context(), "crates/fixture/1.2.3/download", cargoMaxCrate)
	require.NoError(t, err)
	require.Equal(t, saved, data)
	for _, yank := range []bool{true, false} {
		args := []string{"yank", "fixture", "--registry", "gateway", "--version", "1.2.3"}
		if !yank {
			args = append(args, "--undo")
		}
		run("publisher", args...)
		index, err := store.Load(t.Context(), ".meta/fi/xt/fixture", cargoMaxIndex)
		require.NoError(t, err)
		var version cargoEntry
		require.NoError(t, json.Unmarshal(index, &version))
		require.Equal(t, yank, version.Yanked)
		if yank {
			// A lockfile still permits downloading a yanked crate. A fresh
			// resolution of the same exact requirement must fail.
			require.NoError(t, os.RemoveAll(filepath.Join(dir, "cargo/registry")))
			run("reader", "fetch", "--locked")
			require.NoError(t, os.Remove(filepath.Join(dir, "reader/Cargo.lock")))
			output, err := cargo("reader", "fetch")
			require.Error(t, err)
			// Cargo 1.75 reports no matching package for an all-yanked index.
			require.Regexp(t, "no matching package named .fixture.|yanked", string(output))
		} else {
			run("reader", "fetch")
		}
	}
}

func serveCargo(w http.ResponseWriter, r *http.Request, suffix, baseURL string, store packageStore) bool {
	return (repository{Format: "cargo", Project: "demo", ID: 7}).serveCargo(w, r, suffix, baseURL, store)
}
