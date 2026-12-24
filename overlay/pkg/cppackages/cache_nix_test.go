// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const cacheNixInfo = `StorePath: %s/` + nixAlphabet + `-fixture
URL: nar/%x.nar%s
Compression: %s
FileHash: sha256:%x
FileSize: %d
NarHash: sha256:%x
NarSize: %d
References:` + " \n"

func TestCacheNix(t *testing.T) {
	repo := repository{Format: "nix"}
	info, ok := repo.nixCache("nix-cache-info")
	require.True(t, ok)
	_, err := info.index([]byte("StoreDir: /nix/store\nWantMassQuery: 1\nPriority: 10\n"))
	require.NoError(t, err)
	for _, bad := range []string{"StoreDir: /nix/../tmp\n", "StoreDir: /nix/store\nStoreDir: /other/store\n", "StoreDir: /nix/store\nWantMassQuery: -1\n"} {
		_, err = info.index([]byte(bad))
		require.ErrorIs(t, err, errIntegrity, bad)
	}

	digest := sha256.Sum256([]byte("nar"))
	remote := fmt.Sprintf("nar/%x.nar", digest)
	local := fmt.Sprintf("nar/%s/%x.nar", nixAlphabet, digest)
	data := fmt.Sprintf(cacheNixInfo, "/nix/store", digest, "", "none", digest, 3, digest, 3) + "Sig: signer-a:data\nSig: signer-b:data\n"
	route, ok := repo.nixCache(local)
	require.True(t, ok)
	require.Equal(t, nixAlphabet+".narinfo", route.parent)
	metadata, ok := repo.nixCache(route.parent)
	require.True(t, ok)
	index, err := metadata.index([]byte(data))
	require.NoError(t, err)
	require.Equal(t, strings.Replace(data, remote, local, 1), string(index.data))
	require.Equal(t, cacheFile{path: remote, digest: fmt.Sprintf("sha256:%x", digest), size: 3}, index.files[local])
	for _, key := range []string{remote, "nar/" + nixAlphabet + "/not-a-nar", strings.Repeat("e", 32) + ".narinfo", "nar/invalid/1234.nar"} {
		_, ok := repo.nixCache(key)
		require.False(t, ok, key)
	}
	for _, bad := range []string{
		data + "URL: nar/abcd.nar\n",
		strings.Replace(data, nixAlphabet, strings.Repeat("a", 32), 1),
		strings.Replace(data, remote, "https://outside.test/nar/abcd.nar", 1),
		strings.Replace(data, remote, "nar/../other.nar", 1),
		strings.Replace(data, remote, "nar/%2fother.nar", 1),
		strings.Replace(data, "FileHash: sha256", "FileHash: md5", 1),
		strings.Replace(data, "FileSize: 3", "FileSize: 0", 1),
		strings.Replace(data, "NarSize: 3", "NarSize: junk", 1),
		strings.Replace(data, "NarSize: 3", "NarSize: 4", 1),
		strings.Replace(data, remote, "nar/"+strings.Repeat("x", 256)+".nar", 1),
	} {
		_, err = metadata.index([]byte(bad))
		require.ErrorIs(t, err, errIntegrity, bad)
	}
}

func TestCacheNixDigests(t *testing.T) {
	empty := sha256.Sum256(nil)
	encoded := fmt.Sprintf("sha256:%x", empty)
	require.Equal(t, encoded, nixSHA256("sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73"))
	require.Equal(t, encoded, nixSHA256("sha256-"+base64.StdEncoding.EncodeToString(empty[:])))
	for _, invalid := range []string{"sha256:" + strings.Repeat("2", 52), "sha256:0" + strings.Repeat("e", 51), "sha256:beef", "sha256-AAA="} {
		require.Empty(t, nixSHA256(invalid))
	}
}

func TestCacheNixCompressedSize(t *testing.T) {
	digest := sha256.Sum256([]byte("nar"))
	root, _ := cacheTestServer(t, "nix", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + nixAlphabet + ".narinfo":
			// A matching FileHash alone cannot make the wrong FileSize acceptable.
			fmt.Fprintf(w, cacheNixInfo, "/nix/store", digest, ".xz", "xz", digest, 4, digest, 3)
		case fmt.Sprintf("/nar/%x.nar.xz", digest):
			_, _ = io.WriteString(w, "nar")
		default:
			http.NotFound(w, r)
		}
	}))
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, root+fmt.Sprintf("nar/%s/%x.nar.xz", nixAlphabet, digest), nil)
	require.NoError(t, err)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusBadGateway, resp.StatusCode)
}

// The isolated fixture is read with dump-path only. No substitutes are
// installed and the host daemon and trust configuration are never used.
func TestCacheNixClient(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_NIX_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_NIX_TEST=1 with nix installed")
	}
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	run := func(args ...string) []byte {
		home := t.TempDir()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "nix", args...)
		cmd.Dir = home
		cmd.Env = []string{
			"HOME=" + home, "PATH=" + os.Getenv("PATH"), "LD_LIBRARY_PATH=" + os.Getenv("LD_LIBRARY_PATH"),
			"NIX_CONFIG=experimental-features = nix-command\nbuild-users-group =\nsubstituters =",
			"NIX_STATE_DIR=" + home + "/state", "NIX_STORE_DIR=" + store, "NIX_CONF_DIR=" + home + "/conf",
			"NIX_LOG_DIR=" + home + "/log", "NIX_DATA_DIR=" + home + "/data", "NIX_LOCALSTATE_DIR=" + home + "/local",
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		data, err := cmd.Output()
		require.NoError(t, err, stderr.String())
		return data
	}
	fixture := filepath.Join(dir, "source")
	require.NoError(t, os.WriteFile(fixture, []byte("fixture"), 0600))
	nar := run("nar", "dump-path", fixture)
	require.NotEmpty(t, nar)
	var compressed bytes.Buffer
	archive := gzip.NewWriter(&compressed)
	_, err := archive.Write(nar)
	require.NoError(t, err)
	require.NoError(t, archive.Close())
	digest := sha256.Sum256(compressed.Bytes())
	root, stop := cacheTestServer(t, "nix", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/nix-cache-info":
			_, _ = io.WriteString(w, "StoreDir: "+store+"\nWantMassQuery: 1\nPriority: 10\n")
		case "/" + nixAlphabet + ".narinfo":
			fmt.Fprintf(w, cacheNixInfo, store, digest, ".gz", "gzip", digest, compressed.Len(), sha256.Sum256(nar), len(nar))
		case fmt.Sprintf("/nar/%x.nar.gz", digest):
			_, _ = w.Write(compressed.Bytes())
		default:
			http.NotFound(w, r)
		}
	}))
	fetch := func() {
		data := run("store", "dump-path", "--store", root, store+"/"+nixAlphabet+"-fixture")
		require.Equal(t, nar, data)
	}
	fetch()
	stop()
	fetch()
}
