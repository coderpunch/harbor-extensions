// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/stretchr/testify/require"
)

// Optional developer check. All services are loopback fixtures. Each command
// has a fresh home, a dedicated trust root and no inherited credentials.
func TestPackageClients(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CLIENT_TESTS") != "1" {
		t.Skip("set HARBOR_PACKAGE_CLIENT_TESTS=1 for npm, pip and Go")
	}
	repo := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("unexpected backend credential")
		}
		switch r.URL.EscapedPath() {
		case "/npm/@example%2Ffixture":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"name":"@example/fixture","dist-tags":{"latest":"1.2.3"},"versions":{"1.2.3":{"name":"@example/fixture","version":"1.2.3"}}}`)
		case "/pypi/simple/fixture/":
			w.Header().Set("Content-Type", "application/vnd.pypi.simple.v1+json")
			_, _ = io.WriteString(w, `{"meta":{"api-version":"1.0"},"name":"fixture","files":[{"filename":"fixture-1.2.3-py3-none-any.whl","url":"fixture-1.2.3-py3-none-any.whl","hashes":{}}]}`)
		case "/go/example.org/fixture/@v/v1.2.3.info":
			_, _ = io.WriteString(w, `{"Version":"v1.2.3","Time":"2026-01-01T00:00:00Z"}`)
		case "/go/example.org/fixture/@v/v1.2.3.mod":
			_, _ = io.WriteString(w, "module example.org/fixture\n")
		default:
			http.Error(w, "missing", 404)
		}
	}))
	defer repo.Close()
	var entries []string
	for _, format := range []string{"npm", "go", "pypi"} {
		entries = append(entries, fmt.Sprintf(`{"project":"demo","project_id":7,"format":%q,"url":%q}`, format, repo.URL+"/"+format+"/"))
	}
	repos, err := load(file(t, `{"repositories":[`+strings.Join(entries, ",")+`]}`))
	require.NoError(t, err)
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if ok && u == "foo" && p == "bar" {
			r = r.WithContext(security.NewContext(r.Context(), principal{action: rbac.ActionPull}))
		}
		repos.serve(w, r, findProject, repo.Client().Transport)
	}))
	defer gateway.Close()
	base := gateway.URL + prefix
	registry := base + "npm/demo/"
	config := file(t, fmt.Sprintf("registry=%s\n%s:_auth=Zm9vOmJhcg==\n", registry, strings.TrimPrefix(registry, "https:")))
	cert := file(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: gateway.Certificate().Raw})))
	netrc := file(t, "machine 127.0.0.1 login foo password bar\nmachine "+strings.TrimPrefix(gateway.URL, "https://")+" login foo password bar\n")
	for _, tc := range []struct {
		binary    string
		args, env []string
	}{
		{"npm", []string{"--no-update-notifier", "--fetch-retries=0", "view", "@example/fixture", "version"}, []string{"npm_config_userconfig=" + config, "NODE_EXTRA_CA_CERTS=" + cert}},
		{"python3", []string{"-m", "pip", "--disable-pip-version-check", "--no-input", "--retries", "0", "index", "versions", "fixture", "--index-url", base + "pypi/demo/simple/"}, []string{"PIP_CERT=" + cert, "PIP_CONFIG_FILE=/dev/null"}},
		{"go", []string{"list", "-m", "example.org/fixture@v1.2.3"}, []string{"GOENV=off", "GOTOOLCHAIN=local", "GOAUTH=netrc", "GOPROXY=" + base + "go/demo/", "GOSUMDB=off", "SSL_CERT_FILE=" + cert}},
	} {
		t.Run(tc.binary, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, tc.binary, tc.args...)
			cmd.Dir = t.TempDir()
			cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + cmd.Dir, "NETRC=" + netrc}, tc.env...)
			output, err := cmd.CombinedOutput()
			require.NoError(t, err, string(output))
			require.Contains(t, string(output), "1.2.3")
		})
	}
}
