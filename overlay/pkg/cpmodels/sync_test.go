// SPDX-License-Identifier: Apache-2.0

package cpmodels

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"
)

const (
	fixtureCommit   = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fixtureHost     = "harbor.example.test"
	fixtureWeights  = "synthetic weights"
	fixtureManifest = "/v2/models/demo/manifests/" + fixtureCommit
)

// The injected transport sends all traffic to a local TLS listener. Preserve
// the original authority for routing and for relative registry upload URLs.
type fixtureTransport struct{ server *httptest.Server }

func (rt fixtureTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		return nil, fmt.Errorf("unexpected transport scheme")
	}
	local := req.Clone(req.Context())
	local.Host = req.URL.Host
	local.URL.Host = rt.server.Listener.Addr().String()
	resp, err := rt.server.Client().Transport.RoundTrip(local)
	if err == nil {
		resp.Request = req
	}
	return resp, err
}

type modelFixture struct {
	t *testing.T
	http.RoundTripper
	registry                  http.Handler
	metadata                  map[string]any
	config                    json.RawMessage
	problem                   string
	downloads, pushes, writes atomic.Int32
	fileRequests              atomic.Int32
}

func newModelFixture(t *testing.T, problem string) *modelFixture {
	t.Helper()
	directory := t.TempDir()
	token, robot := filepath.Join(directory, "token"), filepath.Join(directory, "robot.json")
	require.NoError(t, os.WriteFile(token, []byte("hub-test\n"), 0600))
	require.NoError(t, os.WriteFile(robot, []byte(`{"username":"robot$sync","password":"test"}`), 0600))
	config, err := json.Marshal(map[string]any{
		"model": "org/demo", "revision": fixtureCommit, "destination": fixtureHost + "/models/demo",
		"allow_licenses": []string{"mit"}, "include": []string{"*.safetensors", "*.json", "README.md"},
		"exclude": []string{"*/*"}, "max_bytes": 1024, "robot_file": robot, "hf_token_file": token,
	})
	require.NoError(t, err)
	f := &modelFixture{t: t, problem: problem,
		registry: registry.New(registry.Logger(log.New(io.Discard, "", 0)))}
	git := func(name, body string) map[string]any {
		blob := fmt.Sprintf("blob %d\x00%s", len(body), body)
		return map[string]any{"rfilename": name, "size": len(body), "blobId": fmt.Sprintf("%x", sha1.Sum([]byte(blob)))}
	}
	weight := map[string]any{"rfilename": "model.safetensors", "size": len(fixtureWeights),
		"lfs": map[string]any{"size": len(fixtureWeights), "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(fixtureWeights)))}}
	card := map[string]any{"license": "mit"}
	f.metadata = map[string]any{"id": "org/demo", "sha": fixtureCommit, "cardData": card,
		"siblings": []any{weight, git("config.json", `{"model_type":"fixture"}`), git("README.md", "fixture model\n"),
			git("tools.py", "never import"), git("unused/other.json", "exclude")}}
	var p profile
	require.NoError(t, json.Unmarshal(config, &p))
	approved := &Manifest{Licenses: []string{"mit"}}
	for _, i := range []int{2, 1, 0} {
		entry := f.metadata["siblings"].([]any)[i].(map[string]any)
		size := int64(entry["size"].(int))
		object := "sha256:" + weight["lfs"].(map[string]any)["sha256"].(string)
		if hash, ok := entry["blobId"].(string); ok {
			object = "git:" + hash
		}
		approved.Files = append(approved.Files, ManifestFile{Path: entry["rfilename"].(string), Object: object, Size: &size})
	}
	approved.Digest = p.selectionDigest(approved.Files, approved.Licenses)
	p.Approved = approved
	f.config, err = json.Marshal(p)
	require.NoError(t, err)
	switch problem {
	case "unapproved secondary license":
		card["license"] = []string{"mit", "other"}
	case "missing license":
		delete(card, "license")
	case "unexpected commit":
		f.metadata["sha"] = strings.Repeat("b", 40)
	case "incorrect repository":
		f.metadata["id"] = "other/source"
	case "path traversal":
		weight["rfilename"] = `..\model.safetensors`
	case "over budget":
		weight["size"] = 1025
		weight["lfs"].(map[string]any)["size"] = 1025
	}
	server := httptest.NewTLSServer(f)
	t.Cleanup(server.Close)
	f.RoundTripper = fixtureTransport{server}
	return f
}

func (f *modelFixture) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const base = "/org/demo/resolve/" + fixtureCommit + "/"
	switch r.Host {
	case "huggingface.co":
		if strings.HasPrefix(r.URL.Path, base) {
			f.fileRequests.Add(1)
		}
		if r.Header.Get("Authorization") != "Bearer hub-test" || r.Method != http.MethodGet {
			f.t.Error("missing Hub credential or unexpected Hub method")
			break
		}
		switch r.URL.Path {
		case "/api/models/org/demo/revision/" + fixtureCommit:
			if r.URL.Query().Get("blobs") != "true" {
				f.t.Error("missing blob metadata query")
			}
			_ = json.NewEncoder(w).Encode(f.metadata)
		case base + "README.md":
			if f.problem == "Git integrity" {
				_, _ = io.WriteString(w, "fixture model!")
				return
			}
			_, _ = io.WriteString(w, "fixture model\n")
		case base + "config.json":
			_, _ = io.WriteString(w, `{"model_type":"fixture"}`)
		case base + "model.safetensors":
			f.downloads.Add(1)
			host := "cdn-lfs.hf.co"
			if f.problem == "untrusted CDN" {
				host = "cdn-lfs.hf.co.invalid"
			}
			http.Redirect(w, r, "https://"+host+"/weight?sig=private-example", http.StatusFound)
		default:
			f.t.Error("unexpected or excluded Hub path")
			http.NotFound(w, r)
		}
		return
	case "cdn-lfs.hf.co":
		if r.Header.Get("Authorization") != "" {
			f.t.Error("credential leaked to CDN")
		}
		data := fixtureWeights
		switch f.problem {
		case "LFS integrity":
			data = strings.ToUpper(data)
		case "truncated":
			data = data[1:]
		case "oversized":
			data += "!"
		}
		_, _ = io.WriteString(w, data)
		return
	case fixtureHost:
		if r.URL.Path == "/service/token" {
			user, password, ok := r.BasicAuth()
			if !ok || user != "robot$sync" || password != "test" {
				f.t.Error("incorrect Harbor robot authentication")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, `{"token":"registry-test","expires_in":1200}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer registry-test" {
			host := fixtureHost
			if f.problem == "untrusted token realm" {
				host = "other.example.test"
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="https://`+host+`/service/token",service="harbor-registry"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			f.writes.Add(1)
			if r.URL.Path == fixtureManifest && r.Method == http.MethodPut {
				f.pushes.Add(1)
			}
		}
		if f.problem == "readback" && f.pushes.Load() != 0 && r.Method == http.MethodHead && r.URL.Path == fixtureManifest {
			http.NotFound(w, r)
			return
		}
		f.registry.ServeHTTP(w, r)
		return
	default:
		f.t.Error("request reached an unapproved host")
	}
	http.Error(w, "unexpected request", http.StatusForbidden)
}

func (f *modelFixture) get(path string) []byte {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "https://"+fixtureHost+path, nil)
	w := httptest.NewRecorder()
	f.registry.ServeHTTP(w, req)
	require.Equal(f.t, http.StatusOK, w.Code)
	return w.Body.Bytes()
}

func TestModelSyncToRegistry(t *testing.T) {
	f := newModelFixture(t, "")
	require.NoError(t, run(t.Context(), f.config, f))
	body := f.get(fixtureManifest)
	// Golden digest from integrations/model-sync/model_sync.py with this
	// selection. Both importers can address the same immutable Harbor tag.
	require.Equal(t, "6f668026178c3311900f97bdab9339dbcc0c7c9a24b0e93feef21654c19c3e38", fmt.Sprintf("%x", sha256.Sum256(body)))
	var manifest struct {
		ArtifactType string
		Layers       []struct {
			Digest      string
			Annotations map[string]string
		}
		Config struct{ Digest string }
	}
	require.NoError(t, json.Unmarshal(body, &manifest))
	require.Equal(t, "application/vnd.cncf.model.manifest.v1+json", manifest.ArtifactType)
	require.Len(t, manifest.Layers, 3)
	require.Contains(t, string(f.get("/v2/models/demo/blobs/"+manifest.Config.Digest)), fixtureCommit)
	files := map[string]string{}
	for _, layer := range manifest.Layers {
		files[layer.Annotations["org.cncf.model.filepath"]] = string(f.get("/v2/models/demo/blobs/" + layer.Digest))
	}
	require.Equal(t, map[string]string{"README.md": "fixture model\n", "config.json": `{"model_type":"fixture"}`, "model.safetensors": fixtureWeights}, files)
	// An identical selection is a no-op. A different variant must not
	// replace the immutable commit tag or transfer the large LFS layer.
	writes := f.writes.Load()
	require.NoError(t, run(t.Context(), f.config, f))
	var other profile
	require.NoError(t, json.Unmarshal(f.config, &other))
	other.Include = []string{"*.safetensors"}
	other.Approved.Files = other.Approved.Files[2:]
	other.Approved.Digest = other.selectionDigest(other.Approved.Files, other.Approved.Licenses)
	variant, err := json.Marshal(other)
	require.NoError(t, err)
	require.ErrorContains(t, run(t.Context(), variant, f), "already has different content")
	require.Equal(t, body, f.get(fixtureManifest))
	require.Equal(t, writes, f.writes.Load())
	require.Equal(t, int32(1), f.downloads.Load())
	require.Equal(t, int32(1), f.pushes.Load())
}

func TestModelSyncRejectsInvalidSources(t *testing.T) {
	for _, problem := range []string{
		"unapproved secondary license", "missing license", "unexpected commit", "incorrect repository",
		"path traversal", "over budget", "Git integrity", "LFS integrity", "truncated", "oversized",
		"untrusted CDN", "untrusted token realm",
	} {
		t.Run(problem, func(t *testing.T) {
			f := newModelFixture(t, problem)
			err := run(t.Context(), f.config, f)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private-example")
			require.NotContains(t, err.Error(), "hub-test")
			require.Zero(t, f.writes.Load())
		})
	}
}

func TestVerifyRegistryReadback(t *testing.T) {
	f := newModelFixture(t, "readback")
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	require.ErrorContains(t, run(t.Context(), f.config, f), "digest verification")
	require.Equal(t, int32(1), f.pushes.Load())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries)
}

func TestRegistryAtPrivateAddressUsesTLS(t *testing.T) {
	// go-containerregistry can propose HTTP on loopback, but the registry
	// should only ever receive requests over TLS.
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("cleartext registry request")
		}
		reg.ServeHTTP(w, r)
	}))
	defer server.Close()
	host := server.Listener.Addr().String()
	tag, err := name.NewTag(host+"/models/demo:"+fixtureCommit, name.StrictValidation)
	require.NoError(t, err)
	rt := registryTransport{host, server.Client().Transport}
	found, err := exists(tag, v1.Hash{}, []remote.Option{remote.WithTransport(rt), remote.WithContext(t.Context())})
	require.NoError(t, err)
	require.False(t, found)
}
