// SPDX-License-Identifier: Apache-2.0

package cpmodels

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidateNeedsNoWorkerSecrets(t *testing.T) {
	root := t.TempDir()
	p := profile{Model: "org/model", Revision: fixtureCommit, Destination: "registry.example:8443/project/model",
		Include: []string{"*.safetensors"}, Licenses: []string{"mit"},
		RobotFile: filepath.Join(root, "absent-robot"), HubTokenFile: filepath.Join(root, "absent-hub"), RegistryCAFile: filepath.Join(root, "absent-ca")}
	size := int64(17)
	p.Approved = &Manifest{Files: []ManifestFile{{Path: "model.safetensors", Size: &size, Object: "sha256:" + strings.Repeat("b", 64)}}, Licenses: []string{"mit"}}
	p.Approved.Digest = p.selectionDigest(p.Approved.Files, p.Approved.Licenses)
	raw, err := json.Marshal(p)
	require.NoError(t, err)
	require.NoError(t, Validate(raw))
	require.Error(t, Run(t.Context(), raw))
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, Run(cancelled, raw), context.Canceled)
	for _, extra := range []string{`"password":"inline"`, `"model":"org/model"`, `"token":"inline"`, `"track":"main"`, `"hub_url":"https://example.com"`} {
		require.Error(t, Validate([]byte(strings.TrimSuffix(string(raw), "}")+","+extra+"}")))
	}
	for _, mutate := range []func(*profile){
		func(p *profile) { p.Revision = "main" },
		func(p *profile) { p.Model = "../org/model" },
		func(p *profile) { p.RobotFile = "" },
		func(p *profile) { p.HubTokenFile = "token" },
		func(p *profile) { p.RegistryCAFile = "/path/../ca" },
		func(p *profile) { p.Licenses = []string{"*"} },
		func(p *profile) { p.Include = nil },
		func(p *profile) { p.Exclude = []string{"[bad"} },
		func(p *profile) { p.Include = []string{"[!a]*.json", "*.safetensors"} },
		func(p *profile) { p.Include = []string{`dir\*.json`, "*.safetensors"} },
		func(p *profile) { p.Exclude = []string{"model*"} },
		func(p *profile) { p.Approved = nil },
		func(p *profile) { p.Approved = &Manifest{Files: p.Approved.Files, Licenses: p.Approved.Licenses} },
		func(p *profile) { p.Destination = "registry.example:8443/project/different" },
		func(p *profile) { p.Revision = strings.Repeat("b", 40) },
		func(p *profile) { p.MaxBytes = -1 },
		func(p *profile) { p.MaxBytes = 1<<40 + 1 },
	} {
		other := p
		mutate(&other)
		data, err := json.Marshal(other)
		require.NoError(t, err)
		require.Error(t, Validate(data))
	}
	for _, dst := range []string{"https://harbor.example/project/model", "registry.example/images", "registry.example/p/../model",
		"h/p/r", "h..example/p/r", "h.example./p/r", "h.example:0/p/r", "h.example/p/" + strings.Repeat("r", 254),
		"registry.example:65536/p/model", "registry.example/p/d:latest", "registry.example/p/d@sha256:bad", "user:123@registry.example/p/d"} {
		p.Destination = dst
		p.Approved.Digest = p.selectionDigest(p.Approved.Files, p.Approved.Licenses)
		data, err := json.Marshal(p)
		require.NoError(t, err)
		require.Error(t, Validate(data), dst)
	}
}

func TestRedirectBoundaries(t *testing.T) {
	for _, dst := range []string{"https://huggingface.co/cache", "https://cdn-lfs.huggingface.co/weights", "https://cas-bridge.xethub.hf.co/data"} {
		req := httptest.NewRequest(http.MethodGet, dst, nil)
		req.Header.Set("Authorization", "Bearer fixture")
		req.Header.Set("Referer", "https://cdn.hf.co/file?sig=private")
		require.NoError(t, hubRedirect(req, nil))
		require.Empty(t, req.Header.Get("Referer"))
		require.Equal(t, req.URL.Host == "huggingface.co", req.Header.Get("Authorization") != "")
	}
	for _, dst := range []string{"http://huggingface.co/", "https://cdn.hf.co:444/", "https://huggingface.co.example/", "https://user@huggingface.co/"} {
		require.Error(t, hubRedirect(httptest.NewRequest(http.MethodGet, dst, nil), nil))
	}
	for _, dst := range []string{"http://registry.example/", "https://elsewhere.example/", "https://registry.example:9000/"} {
		_, err := (registryTransport{host: "registry.example"}).RoundTrip(httptest.NewRequest(http.MethodGet, dst, nil))
		require.Error(t, err)
	}
}

func TestMalformedRobotStopsBeforeNetwork(t *testing.T) {
	f := newModelFixture(t, "")
	var p profile
	require.NoError(t, json.Unmarshal(f.config, &p))
	for _, data := range []string{`{}`, `{"username":"robot$test","password":""}`, `{"username":"robot$test","password":"secret","password":"secret"}`} {
		require.NoError(t, os.WriteFile(p.RobotFile, []byte(data), 0600))
		err := run(t.Context(), f.config, f)
		require.ErrorContains(t, err, "robot")
		require.NotContains(t, err.Error(), "secret")
	}
}
