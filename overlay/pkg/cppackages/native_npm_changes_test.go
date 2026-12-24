// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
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
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/stretchr/testify/require"
)

func TestNPMChangePaths(t *testing.T) {
	for _, name := range []string{"pkg", "@scope/pkg"} {
		ref := "/-rev/" + strings.Repeat("0", 64)
		tarball := npmTarball(name, "1.2.3")
		for _, tc := range []struct {
			path, method string
			push, remove bool
		}{
			{name + ref, "PUT", true, true},
			{name + ref, "DELETE", false, true},
			{tarball + ref, "DELETE", false, true},
			{name, "DELETE", false, false},
			{name + ref + "0", "DELETE", false, false},
			{name + ref + "/foo", "DELETE", false, false},
			{name + ref, "GET", false, false},
			{tarball + ref, "PUT", false, false},
			{tarball, "DELETE", false, false},
			{name + "/-/other-1.0.0.tgz" + ref, "DELETE", false, false},
			{name + "/-rev/undefined", "DELETE", false, false},
			{"-/tokens" + ref, "DELETE", false, false},
		} {
			p, d := npmChange(tc.path, tc.method)
			require.Equal(t, tc.push, p, tc.path)
			require.Equal(t, tc.remove, d, tc.path)
		}
	}
}

func TestNPMTagRoutes(t *testing.T) {
	for _, name := range []string{"pkg", "@scope/pkg", "@scope/dist-tags"} {
		target := "-/package/" + name + "/dist-tags"
		require.True(t, npmTagRoute(target, "GET"))
		require.True(t, npmTagRoute(target, "HEAD"))
		require.True(t, npmTagRoute(target+"/beta", "PUT"))
		require.True(t, npmTagRoute(target+"/beta", "DELETE"))
		require.False(t, npmTagRoute(target+"/beta", "GET"))
		require.False(t, npmTagRoute(target+"/beta", "POST"))
		require.False(t, npmTagRoute(target+"/beta/extra", "PUT"))
		require.False(t, npmTagRoute(target+"/constructor", "PUT"))
		require.False(t, npmTagRoute(target, "DELETE"))
	}
	for _, path := range []string{"-/user/foo", "-/tokens", "-/package/@scope/dist-tags", "-/package/x/owners", "-/package/../dist-tags"} {
		require.False(t, npmTagRoute(path, "GET"))
	}
}

func TestNPMRevisionChanges(t *testing.T) {
	const name, base = "@scope/pkg", "https://harbor.example/pkg/npm/demo/"
	s := &npmMemory{objects: map[string][]byte{}}
	request := func(method, path string, body []byte, changes bool, expected int) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, base+path, bytes.NewReader(body))
		handled := serveNPMWithChanges(w, req, path, base, s, changes)
		if expected == 0 {
			require.False(t, handled)
			return nil
		}
		require.True(t, handled)
		require.Equal(t, expected, w.Code, method+" "+path)
		return w.Body.Bytes()
	}
	get := func() npmIndex {
		t.Helper()
		raw := request("GET", name, nil, true, 200)
		var doc npmIndex
		require.NoError(t, json.Unmarshal(raw, &doc))
		require.Len(t, doc.Revision, 64)
		return doc
	}
	encode := func(doc npmIndex) []byte {
		data, err := json.Marshal(doc)
		require.NoError(t, err)
		return data
	}
	var last, archive []byte
	for _, version := range []string{"1.0.0", "1.1.0", "2.0.0"} {
		last, archive = npmFixture(t, name, version, "latest", name, "^1")
		request("PUT", name, last, false, 201)
	}
	raw := request("GET", name, nil, false, 200)
	require.NotContains(t, string(raw), "_rev")
	tags := "-/package/" + name + "/dist-tags"
	require.JSONEq(t, `{"latest":"2.0.0"}`, string(request("GET", tags, nil, true, 200)))
	request("PUT", tags+"/beta", []byte(`"1.0.0"`), false, 405)
	request("PUT", tags+"/beta", []byte(`"3.0.0"`), true, 404)
	request("PUT", tags+"/beta", []byte(`"npm:other"`), true, 400)
	request("PUT", tags+"/v1", []byte(`"1.0.0"`), true, 400)
	request("DELETE", tags+"/beta", nil, true, 404)
	doc := get()
	originalRevision := doc.Revision
	revision := name + "/-rev/" + originalRevision
	payload := npmTarball(name, "2.0.0")
	request("DELETE", payload+"/-rev/"+originalRevision, nil, true, 409)
	request("DELETE", revision, nil, false, 405)
	request("DELETE", revision, []byte("body"), true, 400)
	request("PUT", revision, encode(doc), false, 405)
	require.Equal(t, doc, get())
	for _, change := range []func(*npmIndex){
		func(d *npmIndex) { d.Tags["latest"] = "1.0.0" },
		func(d *npmIndex) { delete(d.Versions, "2.0.0") },
		func(d *npmIndex) { d.Name = "another" },
		func(d *npmIndex) { d.Time["2.0.0"] = "later" },
		func(d *npmIndex) {
			m := d.Versions["1.0.0"]
			m.Dist.Tarball = "https://other.example/x"
			d.Versions["1.0.0"] = m
		},
		func(d *npmIndex) { m := d.Versions["1.0.0"]; m.Deprecated = "bad\x1b[31m"; d.Versions["1.0.0"] = m },
		func(d *npmIndex) {
			m := d.Versions["1.0.0"]
			m.Deprecated = strings.Repeat("A", 2049)
			d.Versions["1.0.0"] = m
		},
	} {
		bad := get()
		change(&bad)
		request("PUT", name, encode(bad), true, 400)
		require.Equal(t, doc, get())
	}
	m := doc.Versions["1.0.0"]
	m.Deprecated = "Please upgrade"
	doc.Versions["1.0.0"] = m
	request("PUT", name, encode(doc), false, 400)
	request("PUT", name, encode(doc), true, 200)
	request("PUT", name, encode(doc), true, 409)
	request("DELETE", revision, nil, true, 409)
	doc = get()
	require.Equal(t, "Please upgrade", doc.Versions["1.0.0"].Deprecated)
	require.NotEqual(t, originalRevision, doc.Revision)
	revision = name + "/-rev/" + doc.Revision
	delete(doc.Versions, "2.0.0")
	doc.Tags["latest"] = "1.0.0"
	request("PUT", revision, encode(doc), true, 400)
	doc.Tags["latest"] = "1.1.0"
	request("PUT", revision, encode(doc), true, 200)
	request("PUT", revision, encode(doc), true, 409)
	doc = get()
	require.Equal(t, "1.1.0", doc.Tags["latest"])
	require.NotContains(t, doc.Versions, "2.0.0")
	request("DELETE", payload+"/-rev/"+doc.Revision, nil, true, 200)
	request("GET", payload, nil, true, 404)
	request("HEAD", payload, nil, false, 404)
	request("GET", name+"/2.0.0", nil, true, 404)
	request("GET", npmTarball(name, "1.0.0"), nil, true, 0)
	require.Equal(t, archive, s.objects[payload])
	request("PUT", name, last, true, 409)
	request("DELETE", name+"/-rev/"+doc.Revision, nil, true, 200)
	request("GET", name, nil, true, 404)
	request("GET", npmTarball(name, "1.0.0"), nil, false, 404)
	request("PUT", name, last, false, 409)
	next, _ := npmFixture(t, name, "3.0.0", "latest", name, "^1")
	request("PUT", name, next, false, 201)
	require.Len(t, get().Versions, 1)
	// Missing publication records must not silently permit version reuse.
	invalid := get()
	delete(invalid.Time, "3.0.0")
	invalid.Revision = ""
	s.objects[".meta/npm/"+name+".json"] = encode(invalid)
	request("GET", npmTarball(name, "3.0.0"), nil, true, 502)
	request("DELETE", name+"/-rev/"+npmRevision(encode(invalid)), nil, true, 502)
}

// Use npm's actual multi-step protocol against a TLS gateway and an isolated
// registry. The gateway permission checks have separate tests.
func TestNPMClientChanges(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CLIENT_TESTS") != "1" {
		t.Skip("set HARBOR_PACKAGE_CLIENT_TESTS=1 for npm")
	}
	const route = prefix + "npm/demo/"
	const name = "@example/fixture"
	client := registryFixture(t, registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	store := nativeStore{registry: client, repo: testOCIRepo}
	lease := func(context.Context, string) (func(), error) { return func() {}, nil }
	repo := repository{Format: "npm", Project: "demo", Storage: "harbor", Publish: true, AllowDelete: true}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pw, ok := r.BasicAuth()
		path, match := strings.CutPrefix(r.URL.Path, route)
		if !ok || user != "foo" || pw != "bar" || !match || !validPath(path) || (r.URL.RawQuery != "" && (r.URL.RawQuery != "write=true" || r.Method != "GET" || !npmValidName(path))) {
			http.Error(w, "invalid request", 400)
			return
		}
		repo.serveNative(w, r, path, false, store, lease)
	}))
	repo.URL = "https://" + srv.Listener.Addr().String() + "/"
	srv.StartTLS()
	defer srv.Close()
	endpoint := srv.URL + route
	npmrc := file(t, fmt.Sprintf("registry=%s\n%s:_auth=Zm9vOmJhcg==\n", endpoint, strings.TrimPrefix(endpoint, "https:")))
	cert := file(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "npm", append([]string{"--no-update-notifier", "--no-audit", "--no-fund", "--ignore-scripts", "--fetch-retries=0"}, args...)...)
		cmd.Dir = dir
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "npm_config_userconfig=" + npmrc, "NODE_EXTRA_CA_CERTS=" + cert}
		output, err := cmd.CombinedOutput()
		require.NoError(t, err, string(output))
	}
	idx := func() npmIndex {
		t.Helper()
		raw, err := store.Load(t.Context(), ".meta/npm/"+name+".json", npmIndexLimit)
		require.NoError(t, err)
		var doc npmIndex
		require.NoError(t, json.Unmarshal(raw, &doc))
		return doc
	}
	for _, v := range []string{"1.2.3", "2.0.0"} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "package.json"), fmt.Appendf(nil, `{"name":%q,"version":%q}`, name, v), 0600))
		run("publish")
	}
	run("dist-tag", "ls", name)
	run("dist-tag", "add", name+"@1.2.3", "old")
	require.Equal(t, "1.2.3", idx().Tags["old"])
	run("dist-tag", "rm", name, "old")
	require.NotContains(t, idx().Tags, "old")
	run("deprecate", name+"@1.x", "Please upgrade")
	require.Equal(t, "Please upgrade", idx().Versions["1.2.3"].Deprecated)
	run("deprecate", name+"@1.x", "")
	require.Empty(t, idx().Versions["1.2.3"].Deprecated)
	run("unpublish", name+"@2.0.0")
	require.Equal(t, "1.2.3", idx().Tags["latest"])
	require.Len(t, idx().Versions, 1)
	run("unpublish", name, "--force")
	require.Empty(t, idx().Versions)
	for _, v := range []string{"1.2.3", "2.0.0"} {
		_, err := store.Load(t.Context(), npmTarball(name, v), npmBodyLimit)
		require.NoError(t, err)
	}
}
