// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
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

type npmMemory struct {
	sync.Mutex
	objects map[string][]byte
}

func (s *npmMemory) Load(_ context.Context, key string, limit int64) ([]byte, error) {
	s.Lock()
	defer s.Unlock()
	data, ok := s.objects[key]
	if !ok {
		return nil, errMissing
	}
	if int64(len(data)) > limit {
		return nil, errIntegrity
	}
	return data, nil
}
func (s *npmMemory) Save(_ context.Context, key string, data []byte, replace bool) error {
	s.Lock()
	defer s.Unlock()
	if replace != strings.HasPrefix(key, ".meta/") {
		return errIntegrity
	}
	if _, exists := s.objects[key]; exists && !replace {
		return errConflict
	}
	s.objects[key] = data
	return nil
}

func npmFixture(t *testing.T, name, version, tag, archiveName, dependency string) ([]byte, []byte) {
	t.Helper()
	var buf bytes.Buffer
	g := gzip.NewWriter(&buf)
	tr := tar.NewWriter(g)
	body := fmt.Sprintf(`{"name":%q,"version":%q,"bin":"bin.js","dependencies":{"dep":%q}}`, archiveName, version, dependency)
	require.NoError(t, tr.WriteHeader(&tar.Header{Name: "package/package.json", Size: int64(len(body)), Mode: 0644}))
	_, err := tr.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	require.NoError(t, g.Close())
	h := sha512.Sum512(buf.Bytes())
	dist := npmDist{Integrity: "sha512-" + base64.StdEncoding.EncodeToString(h[:]), Tarball: "https://bad.example/steal"}
	doc := map[string]any{
		"name":         name,
		"dist-tags":    map[string]string{tag: version},
		"versions":     map[string]npmManifest{version: {Name: name, Version: version, Dist: dist}},
		"_attachments": map[string]npmAttachment{name + "-" + version + ".tgz": {Data: buf.Bytes(), Length: buf.Len()}},
	}
	encoded, err := json.Marshal(doc)
	require.NoError(t, err)
	return encoded, buf.Bytes()
}

func TestNPMPublish(t *testing.T) {
	const name = "@scope/pkg"
	const base = "https://harbor.example/api/cp/v1/pkg/npm/demo/"
	s := &npmMemory{objects: map[string][]byte{}}
	exercise := func(method string, body []byte, expected int) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, base+name, bytes.NewReader(body))
		require.True(t, serveNPM(w, req, name, base, s))
		require.Equal(t, expected, w.Code)
		return w
	}
	v1, tar1 := npmFixture(t, name, "1.2.3", "latest", name, "^1.0.0")
	exercise("PUT", v1, 201)
	exercise("PUT", v1, 409)
	v2, _ := npmFixture(t, name, "2.0.0-rc.1", "next", name, "^2.0.0")
	exercise("PUT", v2, 201)
	require.Equal(t, tar1, s.objects["@scope/pkg/-/pkg-1.2.3.tgz"])
	got := exercise("GET", nil, 200)
	require.NotContains(t, got.Body.String(), "bad.example")
	var meta npmIndex
	require.NoError(t, json.Unmarshal(got.Body.Bytes(), &meta))
	require.Equal(t, map[string]string{"latest": "1.2.3", "next": "2.0.0-rc.1"}, meta.Tags)
	require.Equal(t, base+"@scope/pkg/-/pkg-1.2.3.tgz", meta.Versions["1.2.3"].Dist.Tarball)
	require.Equal(t, "^1.0.0", meta.Versions["1.2.3"].Dependencies["dep"])
	require.Equal(t, "bin.js", meta.Versions["1.2.3"].Bin["pkg"])
	head := exercise("HEAD", nil, 200)
	require.Empty(t, head.Body.Bytes())
	require.Equal(t, got.Header().Get("Content-Length"), head.Header().Get("Content-Length"))
	for _, selector := range []string{"latest", "1.2.3"} {
		w := httptest.NewRecorder()
		target := name + "/" + selector
		require.True(t, serveNPM(w, httptest.NewRequest("GET", base+target, nil), target, base, s))
		require.Equal(t, 200, w.Code)
		var selected npmManifest
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &selected))
		require.Equal(t, meta.Versions["1.2.3"], selected)
	}
	req := httptest.NewRequest("GET", base, nil)
	require.False(t, serveNPM(httptest.NewRecorder(), req, "@scope/pkg/-/pkg-1.2.3.tgz", base, s))
}

func TestNPMRejectUntrustedPublication(t *testing.T) {
	const name = "pkg"
	valid, payload := npmFixture(t, name, "1.2.3", "latest", name, "^1")
	badName, _ := npmFixture(t, name, "1.2.3", "latest", "other", "^1")
	badDependency, _ := npmFixture(t, name, "1.2.3", "latest", name, "https://bad.test/url")
	badVersion, _ := npmFixture(t, name, "1.2.3/../path", "latest", name, "^1")
	badIntegrity := bytes.Replace(valid, []byte("sha512-"), []byte("not-"), 1)
	duplicate := append([]byte(`{"name":"pkg",`), valid[1:]...)
	for _, body := range [][]byte{badName, badDependency, badVersion, badIntegrity, duplicate, []byte("{}")} {
		s := &npmMemory{objects: map[string][]byte{}}
		req := httptest.NewRequest("PUT", "/pkg", bytes.NewReader(body))
		w := httptest.NewRecorder()
		require.True(t, serveNPM(w, req, name, "https://example.test/", s))
		require.Equal(t, 400, w.Code)
		require.Empty(t, s.objects)
	}
	for _, data := range [][]byte{payload[:len(payload)-4], append(payload, 0), []byte("not gzipped")} {
		_, ok := npmArchive(data)
		require.False(t, ok)
	}
}

func TestNPMClientPublishAndInstall(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CLIENT_TESTS") != "1" {
		t.Skip("set HARBOR_PACKAGE_CLIENT_TESTS=1 for npm")
	}
	const route = prefix + "npm/demo/"
	client := registryFixture(t, registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	store := nativeStore{registry: client, repo: testOCIRepo}
	lease := func(context.Context, string) (func(), error) { return func() {}, nil }
	repo := repository{Format: "npm", Project: "demo", Publish: true, Storage: "harbor"}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, pw, ok := r.BasicAuth()
		if !ok || name != "foo" || pw != "bar" {
			http.Error(w, "unauthorized", 401)
			return
		}
		path, ok := strings.CutPrefix(r.URL.Path, route)
		if !ok || !validPath(path) || r.URL.RawQuery != "" || r.Header.Get("Content-Encoding") != "" {
			http.Error(w, "bad request", 400)
			return
		}
		repo.serveNative(w, r, path, false, store, lease)
	}))
	repo.URL = "https://" + srv.Listener.Addr().String() + "/"
	endpoint := strings.TrimSuffix(repo.URL, "/") + route
	srv.StartTLS()
	defer srv.Close()
	npmrc := file(t, fmt.Sprintf("registry=%s\n%s:_auth=Zm9vOmJhcg==\n", endpoint, strings.TrimPrefix(endpoint, "https:")))
	cert := file(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	run := func(dir string, args ...string) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "npm", append([]string{"--no-update-notifier", "--no-audit", "--no-fund", "--ignore-scripts", "--fetch-retries=0"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "npm_config_userconfig=" + npmrc, "NODE_EXTRA_CA_CERTS=" + cert}
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	src, dst := t.TempDir(), t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(src, "package.json"), []byte(`{"name":"@example/fixture","version":"1.2.3"}`), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(src, "index.js"), []byte("module.exports = 42;\n"), 0600))
	run(src, "publish")
	// Inspect the registry-produced packument and archive before installing.
	raw, err := store.Load(t.Context(), ".meta/npm/@example/fixture.json", npmIndexLimit)
	require.NoError(t, err)
	var index npmIndex
	require.NoError(t, json.Unmarshal(raw, &index))
	require.Equal(t, "1.2.3", index.Tags["latest"])
	archive, err := store.Load(t.Context(), "@example/fixture/-/fixture-1.2.3.tgz", npmBodyLimit)
	require.NoError(t, err)
	sum := sha512.Sum512(archive)
	require.Equal(t, "sha512-"+base64.StdEncoding.EncodeToString(sum[:]), index.Versions["1.2.3"].Dist.Integrity)
	run(dst, "install", "@example/fixture@latest")
	payload, err := os.ReadFile(filepath.Join(dst, "node_modules/@example/fixture/index.js"))
	require.NoError(t, err)
	require.Equal(t, "module.exports = 42;\n", string(payload))
}

func TestNPMRetryAfterPartialPublication(t *testing.T) {
	doc, archive := npmFixture(t, "fixture", "1.2.3", "latest", "fixture", "~1")
	key := npmTarball("fixture", "1.2.3")
	for _, tc := range []struct {
		data   []byte
		status int
	}{
		{archive, 201}, {[]byte("different existing object"), 409},
	} {
		store := &npmMemory{objects: map[string][]byte{key: tc.data}}
		w := httptest.NewRecorder()
		req := httptest.NewRequest("PUT", "/fixture", bytes.NewReader(doc))
		require.True(t, serveNPM(w, req, "fixture", "https://example.test/", store))
		require.Equal(t, tc.status, w.Code)
		require.Equal(t, tc.data, store.objects[key])
		_, indexed := store.objects[".meta/npm/fixture.json"]
		require.Equal(t, tc.status == 201, indexed)
	}
}
