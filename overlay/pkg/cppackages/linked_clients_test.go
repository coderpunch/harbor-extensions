// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/lib/config"
	"github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/permission/types"
)

type linkedClientReader struct{ principal }

func (linkedClientReader) Can(_ context.Context, action types.Action, resource types.Resource) bool {
	return action == rbac.ActionPull && (resource == "/project/7/repository" || resource == "/project/8/repository")
}

// Real clients use only the front route. The target alone has package data.
// Simulate Harbor authentication and project lookup but exercise the gateway,
// linked lookup and native storage against a separate loopback TLS registry.
func linkedClientServer(t *testing.T, format string) (string, nativeStore) {
	t.Helper()
	old := config.DefaultCfgManager
	t.Cleanup(func() { config.DefaultCfgManager = old })
	config.InitWithSettings(map[string]any{common.RobotNamePrefix: "robot$"})
	repos := repositories{}
	distribution := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, repo := range repos {
			if strings.HasPrefix(r.URL.Path, "/v2/"+repo.Project+"/cp-packages/"+format+"/") && r.Header.Get("Authorization") == repo.authorization {
				distribution.ServeHTTP(w, r)
				return
			}
		}
		t.Error("storage credential or repository mismatch")
		w.WriteHeader(http.StatusForbidden)
	}))
	t.Cleanup(storage.Close)
	base, err := url.Parse(storage.URL + "/")
	require.NoError(t, err)
	lookup := func(_ context.Context, name string, _ ...project.Option) (*project.Project, error) {
		return &project.Project{Name: name, ProjectID: repos[format+"/"+name].ID}, nil
	}
	gateway := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, prefix+format+"/front/") || r.Method != "GET" && r.Method != "HEAD" {
			t.Errorf("linked client left its read endpoint: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, err := cplinks.WithConfig(r.Context(), []byte(`{"projects":{"front":["target"]}}`))
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if r.Header.Get("Authorization") == "Basic Zm9vOmJhcg==" {
			ctx = security.NewContext(ctx, linkedClientReader{})
		}
		repos.serve(w, r.WithContext(ctx), lookup, storage.Client().Transport)
	}))
	for name, id := range map[string]int64{"front": 7, "target": 8} {
		robot := "robot$" + name + "+storage"
		repos[format+"/"+name] = repository{
			Format: format, Project: name, ID: id, Storage: "harbor", LinkedRead: name == "front",
			URL: "http://" + gateway.Listener.Addr().String() + "/", base: base, robotName: robot,
			authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte(robot+":dummy")),
		}
	}
	gateway.Start()
	t.Cleanup(gateway.Close)
	client := &registryClient{base: base, transport: storage.Client().Transport, authorization: repos[format+"/target"].authorization}
	return repos[format+"/front"].root(), nativeStore{registry: client, repo: "target/cp-packages/" + format}
}

func TestLinkedClientNPM(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CLIENT_TESTS") != "1" {
		t.Skip("set HARBOR_PACKAGE_CLIENT_TESTS=1 for npm")
	}
	root, store := linkedClientServer(t, "npm")
	const name = "@scope/fixture"
	doc, archive := npmFixture(t, name, "1.2.3", "latest", name, "^1.0.0")
	w := httptest.NewRecorder()
	target := strings.TrimSuffix(root, "front/") + "target/"
	require.True(t, serveNPM(w, httptest.NewRequest("PUT", target+name, bytes.NewReader(doc)), name, target, store))
	require.Equal(t, 201, w.Code)
	npmrc := file(t, "registry="+root+"\n"+strings.TrimPrefix(root, "http:")+":_auth=Zm9vOmJhcg==\n")
	dir := t.TempDir()
	runTreeClient(t, "npm", []string{"pack", "--no-update-notifier", "--ignore-scripts", "--fetch-retries=0", "--pack-destination=" + dir, name + "@latest"}, []string{"npm_config_userconfig=" + npmrc})
	saved, err := os.ReadFile(filepath.Join(dir, "scope-fixture-1.2.3.tgz"))
	require.NoError(t, err)
	require.Equal(t, archive, saved)
}

func TestLinkedClientCargo(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_CARGO_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_CARGO_TEST=1 for cargo")
	}
	root, store := linkedClientServer(t, "cargo")
	crate := cargoTestArchive(t, "fixture", "1.2.3", "src/lib.rs")
	body := cargoTestPayload(`{"name":"fixture","vers":"1.2.3","deps":[]}`, crate)
	require.Equal(t, 200, cargoTestRequest(t, store, "PUT", "api/v1/crates/new", body).Code)
	dir := t.TempDir()
	for name, data := range map[string]string{
		"Cargo.toml":       "[package]\nname=\"consumer\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[lib]\npath=\"lib.rs\"\n[dependencies]\nfixture={version=\"=1.2.3\",registry=\"gateway\"}\n",
		"lib.rs":           "",
		"config.toml":      fmt.Sprintf("[registries.gateway]\nindex=%q\ncredential-provider=\"cargo:token\"\n[net]\nretry=0\n", "sparse+"+root),
		"credentials.toml": "[registries.gateway]\ntoken=\"Basic Zm9vOmJhcg==\"\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(data), 0600))
	}
	runTreeClient(t, "cargo", []string{"fetch", "--manifest-path", filepath.Join(dir, "Cargo.toml")}, []string{"CARGO_HOME=" + dir, "LD_LIBRARY_PATH=" + os.Getenv("LD_LIBRARY_PATH")})
	files, err := filepath.Glob(filepath.Join(dir, "registry/cache/*/fixture-1.2.3.crate"))
	require.NoError(t, err)
	require.Len(t, files, 1)
	saved, err := os.ReadFile(files[0])
	require.NoError(t, err)
	require.Equal(t, crate, saved)
}

func TestLinkedClientMaven(t *testing.T) {
	if os.Getenv("HARBOR_PACKAGE_MAVEN_TEST") != "1" {
		t.Skip("set HARBOR_PACKAGE_MAVEN_TEST=1 for Maven")
	}
	root, store := linkedClientServer(t, "maven")
	const (
		start  = `<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>`
		coords = "<groupId>org.example</groupId><artifactId>fixture</artifactId><version>1.2.3</version>"
		pom    = start + coords + "<packaging>pom</packaging></project>"
		path   = "org/example/fixture/1.2.3/fixture-1.2.3.pom"
	)
	require.NoError(t, store.Save(t.Context(), path, []byte(pom), false))
	require.NoError(t, store.Save(t.Context(), path+".sha1", fmt.Appendf(nil, "%x", sha1.Sum([]byte(pom))), false))
	settings := file(t, "<settings><servers><server><id>front</id><username>foo</username><password>bar</password></server></servers><mirrors><mirror><id>front</id><mirrorOf>*</mirrorOf><url>"+root+"</url></mirror></mirrors></settings>")
	child := file(t, start+"<parent>"+coords+"<relativePath/></parent><artifactId>client</artifactId></project>")
	local := t.TempDir()
	runTreeClient(t, "mvn", []string{"-B", "-ntp", "-C", "-s", settings, "-f", child, "-Dmaven.repo.local=" + local, "validate"}, []string{"JAVA_HOME=" + os.Getenv("JAVA_HOME"), "MAVEN_SKIP_RC=1"})
	saved, err := os.ReadFile(filepath.Join(local, path))
	require.NoError(t, err)
	require.Equal(t, pom, string(saved))
}
