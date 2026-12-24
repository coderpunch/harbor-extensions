// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/stretchr/testify/require"
)

type pypiTestStore map[string][]byte

func (s pypiTestStore) Load(_ context.Context, key string, max int64) ([]byte, error) {
	data, ok := s[key]
	if !ok {
		return nil, errMissing
	}
	if int64(len(data)) > max {
		return nil, errIntegrity
	}
	return data, nil
}
func (s pypiTestStore) Save(_ context.Context, key string, b []byte, replace bool) error {
	if _, ok := s[key]; ok && !replace {
		return errConflict
	}
	s[key] = b
	return nil
}

const pypiTestWheel = "demo_pkg-1.2.3-py3-none-any.whl"
const pypiTestMetadata = "Metadata-Version: 2.1\nName: Demo-Pkg\nVersion: 1.2.3\nRequires-Python: >=3\n\n"

func pypiWheel(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for filename, text := range map[string]string{
		"demo_pkg/__init__.py":              "name = 'fixture'\n",
		"demo_pkg-1.2.3.dist-info/METADATA": pypiTestMetadata,
		"demo_pkg-1.2.3.dist-info/WHEEL":    "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
		"demo_pkg-1.2.3.dist-info/RECORD":   "",
	} {
		f, err := zw.Create(filename)
		require.NoError(t, err)
		_, err = f.Write([]byte(text))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	return buf.Bytes()
}

func pypiSdist(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tr := tar.NewWriter(gz)
	require.NoError(t, tr.WriteHeader(&tar.Header{Name: "demo_pkg-1.2.3/", Mode: 0755, Typeflag: tar.TypeDir}))
	require.NoError(t, tr.WriteHeader(&tar.Header{Name: "demo_pkg-1.2.3/PKG-INFO", Mode: 0644, Size: int64(len(pypiTestMetadata))}))
	_, err := tr.Write([]byte(pypiTestMetadata))
	require.NoError(t, err)
	require.NoError(t, tr.Close())
	require.NoError(t, gz.Close())
	return buf.Bytes()
}

func TestPyPI(t *testing.T) {
	store := pypiTestStore{}
	const base = "https://fixture.example/api/cp/v1/pkg/pypi/demo/"
	upload := func(filename string, data []byte, overrides map[string]string) int {
		t.Helper()
		fields := map[string]string{
			":action": "file_upload", "protocol_version": "1", "filetype": "bdist_wheel", "pyversion": "py3",
			"name": "Demo.Pkg", "version": "1.2.3", "sha256_digest": fmt.Sprintf("%x", sha256.Sum256(data)),
		}
		for k, v := range overrides {
			fields[k] = v
		}
		var buf bytes.Buffer
		form := multipart.NewWriter(&buf)
		for k, v := range fields {
			require.NoError(t, form.WriteField(k, v))
		}
		f, err := form.CreateFormFile("content", filename)
		require.NoError(t, err)
		_, err = f.Write(data)
		require.NoError(t, err)
		require.NoError(t, form.Close())
		r := httptest.NewRequest("POST", base+"legacy/", &buf)
		r.Header.Set("Content-Type", form.FormDataContentType())
		w := httptest.NewRecorder()
		require.True(t, servePyPI(w, r, "legacy/", base, store))
		return w.Code
	}
	wheel := pypiWheel(t)
	require.Equal(t, 400, upload(pypiTestWheel, wheel, map[string]string{"sha256_digest": strings.Repeat("1", 64)}))
	require.Equal(t, 400, upload("../"+pypiTestWheel, wheel, nil))
	require.Equal(t, 400, upload(pypiTestWheel, []byte("not a wheel"), nil))
	require.Equal(t, 400, upload("different-1.2.3-py3-none-any.whl", wheel, map[string]string{"name": "different"}))
	require.Empty(t, store)
	require.Equal(t, 200, upload(pypiTestWheel, wheel, nil))
	require.Equal(t, 409, upload(pypiTestWheel, wheel, nil))
	require.Equal(t, 200, upload("demo_pkg-1.2.3.tar.gz", pypiSdist(t), map[string]string{"filetype": "sdist", "pyversion": "source"}))
	require.Equal(t, wheel, store["packages/demo-pkg/"+pypiTestWheel])
	get := func(method, path string) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		require.True(t, servePyPI(w, httptest.NewRequest(method, base+path, nil), path, base, store))
		require.Equal(t, 200, w.Code)
		require.Equal(t, pypiMedia, w.Header().Get("Content-Type"))
		return w
	}
	require.JSONEq(t, `{"meta":{"api-version":"1.0"},"projects":[{"name":"demo-pkg"}]}`, get("GET", "simple/").Body.String())
	var response struct {
		Files []pypiFile `json:"files"`
	}
	require.NoError(t, json.Unmarshal(get("GET", "simple/Demo__Pkg/").Body.Bytes(), &response))
	require.Len(t, response.Files, 2)
	require.Equal(t, base+"packages/demo-pkg/"+pypiTestWheel, response.Files[0].URL)
	require.Equal(t, ">=3", response.Files[0].RequiresPython)
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256(wheel)), response.Files[0].Hashes["sha256"])
	// Legacy HTML clients can discover the project and verify each file.
	for _, media := range []string{"text/html", pypiHTML} {
		for _, path := range []string{"simple/", "simple/Demo__Pkg/"} {
			r := httptest.NewRequest("GET", base+path, nil)
			r.Header.Set("Accept", media)
			w := httptest.NewRecorder()
			require.True(t, servePyPI(w, r, path, base, store))
			require.Equal(t, 200, w.Code)
			require.Equal(t, media, w.Header().Get("Content-Type"))
			require.Contains(t, w.Header().Values("Vary"), "Accept")
			if path == "simple/" {
				require.Contains(t, w.Body.String(), `<a href="`+base+`simple/demo-pkg/">demo-pkg</a>`)
				continue
			}
			pkg, err := parsePyPIHTML("demo-pkg", w.Body.Bytes())
			require.NoError(t, err)
			require.Equal(t, response.Files, pkg.Files)
		}
	}
	require.Empty(t, get("HEAD", "simple/demo-pkg/").Body.String())
	require.False(t, servePyPI(httptest.NewRecorder(), httptest.NewRequest("GET", base, nil), "packages/demo-pkg/"+pypiTestWheel, base, store))
}

// Optional real-client protocol test. Use a disposable wheel, loopback TLS and an OCI registry,
// no pip configuration, and no external package index or user credentials.
func TestPyPIClients(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_TWINE_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_TWINE_TEST=1 with Twine and pip available")
	}
	upstream := httptest.NewTLSServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer upstream.Close()
	origin, err := url.Parse(upstream.URL)
	require.NoError(t, err)
	store := nativeStore{repo: "demo/cp-packages/pypi", registry: &registryClient{base: origin, authorization: "Basic Zm9vOmJhcg==", transport: upstream.Client().Transport}}
	lock := func(context.Context, string) (func(), error) { return func() {}, nil }
	const route = prefix + "pypi/demo/"
	var server *httptest.Server
	server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "fixture" || p != "fixture" || !strings.HasPrefix(r.URL.Path, route) {
			w.Header().Set("WWW-Authenticate", `Basic realm="fixture"`)
			http.Error(w, "unauthorized", 401)
			return
		}
		repo := repository{Format: "pypi", Project: "demo", URL: server.URL}
		repo.serveNative(w, r, strings.TrimPrefix(r.URL.Path, route), false, store, lock)
	}))
	server.StartTLS()
	defer server.Close()
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	require.NoError(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".netrc"), []byte("machine 127.0.0.1 login fixture password fixture\n"), 0600))
	wheel := pypiWheel(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, pypiTestWheel), wheel, 0600))
	const src = "demo_pkg-1.2.3.tar.gz"
	sdist := pypiSdist(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, src), sdist, 0600))
	for _, args := range [][]string{
		{"-m", "twine", "upload", "--non-interactive", "--repository-url", server.URL + route + "legacy/", "--cert", cert, pypiTestWheel, src},
		{"-m", "pip", "--disable-pip-version-check", "--no-input", "download", "--no-deps", "--no-cache-dir", "--only-binary=:all:", "--index-url", server.URL + route + "simple/", "--cert", cert, "--dest", "downloaded", "demo-pkg==1.2.3"},
	} {
		cmd := exec.CommandContext(t.Context(), "python3", args...)
		cmd.Dir = dir
		cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "PYTHONPATH=" + os.Getenv("PYTHONPATH"), "PIP_CONFIG_FILE=/dev/null", "TWINE_USERNAME=fixture", "TWINE_PASSWORD=fixture"}
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, string(output))
	}
	downloaded, err := os.ReadFile(filepath.Join(dir, "downloaded", pypiTestWheel))
	require.NoError(t, err)
	require.Equal(t, wheel, downloaded)
	stored, err := store.Load(t.Context(), "packages/demo-pkg/"+src, pypiFormLimit)
	require.NoError(t, err)
	require.Equal(t, sdist, stored)
}
