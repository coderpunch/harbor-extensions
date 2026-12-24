// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const checksumName = "sum.fixture.test"

func trialChecksumDB(t *testing.T) (*checksumDB, string) {
	t.Helper()
	sk, key, err := note.GenerateKey(rand.Reader, checksumName)
	require.NoError(t, err)
	db := &checksumDB{URL: "https://mirror.example.test/db/", Verifier: key}
	require.NoError(t, db.configure())
	return db, sk
}

func TestCacheSumDBConfig(t *testing.T) {
	db, _ := trialChecksumDB(t)
	old := repository{Format: "go", Storage: "harbor", Upstream: &upstream{URL: "https://mirror.example.test/modules/"}}
	require.NoError(t, old.configureCache())
	_, ok := old.cacheRoute(db.prefix + "supported")
	require.False(t, ok)
	for _, bad := range []checksumDB{
		{}, {URL: db.URL, Verifier: "garbage"},
		{URL: "https://user@mirror.example.test/db/", Verifier: db.Verifier},
		{URL: "http://insecure.example.test/", Verifier: db.Verifier},
	} {
		require.Error(t, bad.configure())
	}
	robot := file(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("robot$demo+cache:test")))
	cfg := fmt.Sprintf(`{"repositories":[{"format":"go","project":"demo","project_id":7,"url":"https://core.test/","storage":"harbor","authorization_file":%q,"upstream":{"url":"https://mirror.example.test/modules/","sumdb":{"url":%q,"verifier":%q}}}]}`, robot, db.URL, db.Verifier)
	repos, err := load(file(t, cfg))
	require.NoError(t, err)
	require.NotEmpty(t, repos["go/demo"].Upstream.SumDB.prefix)
	_, err = load(file(t, strings.Replace(cfg, `"go"`, `"maven"`, 1)))
	require.Error(t, err)
	modKey := old.indexCacheKey("example.org/fixture/@v/list")
	old.Upstream.SumDB = db
	before := old.indexCacheKey(db.prefix + "latest")
	old.Upstream.SumDB.URL = "https://other.example.test/"
	require.NotEqual(t, before, old.indexCacheKey(db.prefix+"latest"))
	require.Equal(t, modKey, old.indexCacheKey("example.org/fixture/@v/list"))
}

func TestCacheSumDBValidation(t *testing.T) {
	db, signer := trialChecksumDB(t)
	for _, path := range []string{
		"sumdb/other.test/supported", db.prefix + "lookup/example.org/a@master", db.prefix + "lookup/UPPER@v1.0.0",
		db.prefix + "lookup/a/../b@v1.0.0", db.prefix + "latest/extra", db.prefix + "tile/8/0/000.p/0",
		db.prefix + "tile/8/0/000.p/256", db.prefix + "tile/8/0/000.p/2/other", db.prefix + "tile/28/0/000",
	} {
		_, ok := db.route(path)
		require.False(t, ok, path)
	}
	record := []byte("example.org/Fixture v1.0.0 h1:" + base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n")
	for _, bad := range [][]byte{nil, []byte("example.org/Fixture v1.0.0 h1:invalid\n"), bytes.Repeat(record, 2), append(bytes.Clone(record), []byte("unrelated\n")...)} {
		require.False(t, checksumLines(bad, "example.org/Fixture", "v1.0.0"))
	}
	backend := sumdb.NewTestServer(signer, func(_, _ string) ([]byte, error) { return record, nil })
	id, err := backend.Lookup(t.Context(), module.Version{Path: "example.org/Fixture", Version: "v1.0.0"})
	require.NoError(t, err)
	head, err := backend.Signed(t.Context())
	require.NoError(t, err)
	framed, err := tlog.FormatRecord(id, record)
	require.NoError(t, err)
	for _, tc := range []struct {
		path string
		raw  []byte
	}{
		{"latest", head},
		{"lookup/example.org/!fixture@v1.0.0", append(framed, head...)},
		{"tile/8/0/000.p/1", make([]byte, 32)},
		{"tile/8/data/000.p/1", append(record, '\n')},
	} {
		route, ok := db.route(db.prefix + tc.path)
		require.True(t, ok, tc.path)
		got, err := route.index(tc.raw)
		require.NoError(t, err)
		require.Equal(t, tc.raw, got.data)
		_, err = route.index([]byte("<html>redirect</html>"))
		require.ErrorIs(t, err, errIntegrity)
	}
	other, _ := trialChecksumDB(t)
	require.False(t, other.signedHead(head, -1))
	wrong, _ := db.route(db.prefix + "lookup/example.org/other@v1.0.0")
	_, err = wrong.index(append(framed, head...))
	require.ErrorIs(t, err, errIntegrity)
}

// Exercise the actual Go client with its checksum verifier enabled. Use
// independent, empty client caches. Both module and checksum endpoints are
// closed on the second run, leaving only the gateway and OCI registry.
func TestCacheGoVerifiedDownload(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_GO_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_GO_TEST=1 for a local signed checksum database")
	}
	db, signer := trialChecksumDB(t)
	const name = "example.org/fixture"
	const version = "v1.2.3"
	const mod = "module " + name + "\n"
	const path = name + "@" + version + "/"
	data := map[string]string{path + "go.mod": mod, path + "fixture.go": "package fixture\n"}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for filename, s := range data {
		f, err := z.Create(filename)
		require.NoError(t, err)
		_, err = io.WriteString(f, s)
		require.NoError(t, err)
	}
	require.NoError(t, z.Close())
	modSum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(mod)), nil })
	require.NoError(t, err)
	zipSum, err := dirhash.Hash1([]string{path + "go.mod", path + "fixture.go"}, func(f string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(data[f])), nil })
	require.NoError(t, err)
	checksum := sumdb.NewServer(sumdb.NewTestServer(signer, func(p, v string) ([]byte, error) {
		if p != name || v != version {
			return nil, os.ErrNotExist
		}
		return fmt.Appendf(nil, "%s %s %s\n%s %s/go.mod %s\n", p, v, zipSum, p, v, modSum), nil
	}))
	var lookups, tiles, downloads atomic.Int32
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/checksums/") {
			if r.Header.Get("Authorization") != "" {
				t.Error("module credentials reached the checksum origin")
			}
			if strings.HasPrefix(r.URL.Path, "/checksums/lookup/") {
				lookups.Add(1)
			}
			if strings.HasPrefix(r.URL.Path, "/checksums/tile/") {
				tiles.Add(1)
			}
			http.StripPrefix("/checksums", checksum).ServeHTTP(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer modules" {
			t.Error("expected module origin credentials")
		}
		switch r.URL.Path {
		case "/modules/" + name + "/@v/" + version + ".info":
			fmt.Fprintf(w, `{"Version":%q,"Time":"2026-01-01T00:00:00Z"}`, version)
		case "/modules/" + name + "/@v/" + version + ".mod":
			io.WriteString(w, mod)
		case "/modules/" + name + "/@v/" + version + ".zip":
			downloads.Add(1)
			w.Write(buf.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	defer source.Close()
	db.URL = source.URL + "/checksums/"
	repo := repository{Format: "go", Project: "demo", ID: 7, Storage: "harbor", Upstream: &upstream{
		URL: source.URL + "/modules/", AuthFile: file(t, "Bearer modules"), SumDB: db,
	}}
	require.NoError(t, repo.configureCache())
	store := cacheTestStore(t)
	var mu sync.Mutex
	lock := func(context.Context, string) (func(), error) { mu.Lock(); return mu.Unlock, nil }
	transport := source.Client().Transport
	var mismatch atomic.Bool
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mismatch.Load() && strings.HasSuffix(r.URL.Path, ".mod") {
			io.WriteString(w, mod+"// difference\n")
			return
		}
		if direct, ok := strings.CutPrefix(r.URL.Path, "/go-sumdb/demo/"); ok {
			repo.serveCache(w, r, db.prefix+direct, store, lock, transport)
			return
		}
		object, ok := strings.CutPrefix(r.URL.Path, "/go/demo/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		repo.serveCache(w, r, object, store, lock, transport)
	}))
	defer gateway.Close()
	root := gateway.URL + "/go/demo/"
	for i := range 3 {
		if i == 1 {
			source.Close()
		}
		verifier := db.Verifier
		if i == 2 {
			verifier += " " + gateway.URL + "/go-sumdb/demo"
		}
		got := runTreeClient(t, "go", []string{"mod", "download", "-json", name + "@" + version}, []string{
			"GOPROXY=" + root, "GOSUMDB=" + verifier, "GOAUTH=off", "GOTOOLCHAIN=local", "GOENV=off",
			"HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1",
		})
		require.Contains(t, got, zipSum)
		require.Contains(t, got, modSum)
		require.EqualValues(t, 1, lookups.Load())
		require.Positive(t, tiles.Load())
		require.EqualValues(t, 1, downloads.Load())
	}
	// Check the client's independent trust decision with a different go.mod
	// and the original, valid signed sumdb response.
	mismatch.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "mod", "download", name+"@"+version)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{"HOME=" + cmd.Dir, "PATH=" + os.Getenv("PATH"), "GOPROXY=" + root, "GOSUMDB=" + db.Verifier, "GOENV=off", "GOTOOLCHAIN=local", "GOAUTH=off",
		"HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1"}
	output, err := cmd.CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(output), "checksum mismatch")
}
