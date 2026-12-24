// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/lib/config"
	"github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/goharbor/harbor/src/pkg/project/models"
)

func TestLinkedConfiguration(t *testing.T) {
	auth := file(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("robot$demo+reader:dummy")))
	for _, tc := range []struct {
		format, storage string
		cache, want     bool
	}{
		{"npm", "harbor", false, true}, {"maven", "harbor", false, true}, {"cargo", "harbor", false, true},
		{"go", "harbor", false, false}, {"npm", "external", false, false}, {"npm", "harbor", true, false},
	} {
		repo := repository{Project: "demo", ID: 7, Format: tc.format, Storage: tc.storage, AuthFile: auth, URL: "https://harbor.example/", LinkedRead: true}
		if tc.cache {
			repo.Upstream = &upstream{URL: "https://registry.example/"}
		}
		doc, err := json.Marshal(map[string]any{"repositories": []repository{repo}})
		require.NoError(t, err)
		repos, err := load(file(t, string(doc)))
		if tc.want {
			require.NoError(t, err)
			require.True(t, repos[tc.format+"/demo"].LinkedRead)
		} else {
			require.Error(t, err)
		}
	}
}

type linkedActor struct {
	principal
	deny types.Resource
}

func (a linkedActor) Can(_ context.Context, action types.Action, resource types.Resource) bool {
	return resource != a.deny && action == a.action
}

type linkFixture struct {
	repos     repositories
	projects  map[string]*project.Project
	transport http.RoundTripper
	graph     string
	actor     linkedActor
	blocked   map[string]bool
	format    string
	lookups   []string
}

func makeLinks(t *testing.T, format string) *linkFixture {
	t.Helper()
	old := config.DefaultCfgManager
	t.Cleanup(func() { config.DefaultCfgManager = old })
	config.InitWithSettings(map[string]any{common.RobotNamePrefix: "robot$"})
	f := &linkFixture{repos: repositories{}, projects: map[string]*project.Project{}, format: format, actor: linkedActor{principal: principal{action: rbac.ActionPull}},
		graph: `{"projects":{"front":["mid","last"],"mid":["leaf"]}}`}
	backend := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v2/"), "/")
		expected := "Basic " + base64.StdEncoding.EncodeToString([]byte("robot$"+name+"+reader:dummy"))
		if expected != r.Header.Get("Authorization") || r.Header.Get("Cookie") != "" {
			t.Error("wrong credential")
			w.WriteHeader(403)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	base, err := url.Parse(server.URL + "/")
	require.NoError(t, err)
	f.transport = server.Client().Transport
	for i, name := range []string{"front", "mid", "leaf", "last"} {
		id := int64(i + 7)
		f.projects[name] = &project.Project{Name: name, ProjectID: id}
		robot := "robot$" + name + "+reader"
		f.repos[format+"/"+name] = repository{Format: format, Project: name, ID: id, Storage: "harbor", LinkedRead: name == "front", Publish: true, AllowDelete: format == "npm",
			URL: base.String(), base: base, robotName: robot, authorization: "Basic " + base64.StdEncoding.EncodeToString([]byte(robot+":dummy"))}
	}
	return f
}
func (f *linkFixture) store(t *testing.T, name string) nativeStore {
	t.Helper()
	s, err := f.repos[f.format+"/"+name].packageStore(t.Context(), f.transport)
	require.NoError(t, err)
	return s
}
func (f *linkFixture) call(t *testing.T, method, path string, status int) *httptest.ResponseRecorder {
	t.Helper()
	f.lookups = nil
	req := request(method, f.format+"/front/"+path, f.actor.action)
	req.Header.Set("Content-Encoding", "unsupported") // stop writes before the Redis lease
	ctx, err := cplinks.WithConfig(req.Context(), []byte(f.graph))
	require.NoError(t, err)
	ctx = WithDisabledRoutes(security.NewContext(ctx, f.actor), f.blocked)
	w := httptest.NewRecorder()
	f.repos.serve(w, req.WithContext(ctx), func(_ context.Context, name string, _ ...project.Option) (*project.Project, error) {
		f.lookups = append(f.lookups, name)
		return f.projects[name], nil
	}, f.transport)
	require.Equal(t, status, w.Code, "%s %s %v", method, path, f.lookups)
	return w
}

func TestLinkedMavenOrder(t *testing.T) {
	f := makeLinks(t, "maven")
	const key = "org/demo/app/1/app-1.jar"
	ctx := t.Context()
	for _, name := range []string{"leaf", "last"} {
		require.NoError(t, f.store(t, name).Save(ctx, key, []byte(name), false))
	}
	require.NoError(t, f.store(t, "last").Save(ctx, key+".sha256", []byte("wrong sidecar"), false))
	require.Equal(t, "leaf", f.call(t, "GET", key, 200).Body.String())
	require.Equal(t, []string{"front", "mid", "leaf", "last"}, f.lookups)
	f.call(t, "GET", key+".sha256", 404)
	require.NoError(t, f.store(t, "leaf").Save(ctx, key+".sha256", []byte("matching sidecar"), false))
	require.Equal(t, "matching sidecar", f.call(t, "GET", key+".sha256", 200).Body.String())
	require.Empty(t, f.call(t, "HEAD", key, 200).Body.Bytes())
	f.graph = `{"projects":{"front":["last","mid"],"mid":["leaf"]}}`
	require.Equal(t, "last", f.call(t, "GET", key, 200).Body.String())
	require.NoError(t, f.store(t, "front").Save(ctx, key, []byte("local"), false))
	require.Equal(t, "local", f.call(t, "GET", key, 200).Body.String())
	f.actor.action = rbac.ActionPush
	f.call(t, "PUT", key, 415)
	require.Equal(t, []string{"front"}, f.lookups)
}

func TestLinkedProjectGuards(t *testing.T) {
	f := makeLinks(t, "maven")
	const key = "org/demo/app/1/app-1.jar"
	require.NoError(t, f.store(t, "leaf").Save(t.Context(), key, []byte("private"), false))
	f.graph = `{"projects":{"front":["mid"],"mid":["leaf"]}}`
	entry := f.repos["maven/front"]
	entry.LinkedRead = false
	f.repos["maven/front"] = entry
	f.call(t, "GET", key, 404)
	require.Equal(t, []string{"front"}, f.lookups)
	entry.LinkedRead = true
	f.repos["maven/front"] = entry
	f.projects["front"].SetMetadata(models.ProMetaPreventVul, "true")
	f.call(t, "GET", key, 404)
	require.Equal(t, []string{"front"}, f.lookups)
	f.projects["front"].SetMetadata(models.ProMetaPreventVul, "false")
	f.actor.deny = "/project/8/repository"
	f.call(t, "GET", key, 404)
	require.NotContains(t, f.lookups, "leaf")
	f.actor.deny = "/project/9/repository"
	f.call(t, "GET", key, 404)
	f.actor.deny = "/project/7/repository"
	f.call(t, "GET", key, 403)
	f.actor.deny = ""
	f.blocked = map[string]bool{f.repos["maven/mid"].routeKey(): true}
	f.call(t, "GET", key, 404)
	require.NotContains(t, f.lookups, "leaf")
	f.blocked = nil
	p := f.projects["mid"]
	p.ProjectID++
	f.call(t, "GET", key, 503)
	p.ProjectID--
	p.Deleted = true
	f.call(t, "GET", key, 503)
	p.Deleted = false
	for _, k := range []string{models.ProMetaEnableContentTrust, models.ProMetaEnableContentTrustCosign, models.ProMetaPreventVul, "linked_projects_opt_out", models.ProMetaPublic} {
		p.SetMetadata(k, "true")
		f.call(t, "GET", key, 404)
		p.SetMetadata(k, "false")
	}
	p.SetMetadata(models.ProMetaProxyCacheFilterPattern, "different/**")
	f.call(t, "GET", key, 404)
	p.SetMetadata(models.ProMetaProxyCacheFilterPattern, "cp-packages/**")
	f.call(t, "GET", key, 200)
	saved := f.repos["maven/mid"]
	other := saved
	other.URL = "https://different.example/"
	f.repos["maven/mid"] = other
	f.call(t, "GET", key, 404)
	f.repos["maven/mid"] = saved
	f.graph = `{"projects":{}}`
	f.call(t, "GET", key, 404)
}

func TestLinkedNPMOwnership(t *testing.T) {
	f := makeLinks(t, "npm")
	const name = "@scope/pkg"
	publish := func(project, v string) {
		doc, _ := npmFixture(t, name, v, "latest", name, "^1.0.0")
		w := httptest.NewRecorder()
		require.True(t, serveNPM(w, httptest.NewRequest("PUT", "/", bytes.NewReader(doc)), name, "https://unused.test/", f.store(t, project)))
		require.Equal(t, 201, w.Code)
	}
	publish("leaf", "1.0.0")
	publish("last", "2.0.0")
	idx := f.call(t, "GET", "@scope%2Fpkg", 200)
	require.Contains(t, idx.Body.String(), f.repos["npm/front"].root()+npmTarball(name, "1.0.0"))
	require.NotContains(t, idx.Body.String(), "_rev")
	f.call(t, "GET", name+"/latest", 200)
	f.call(t, "GET", name+"?write=true", 404)
	require.Equal(t, []string{"front"}, f.lookups)
	f.call(t, "GET", npmTarball(name, "1.0.0"), 200)
	f.call(t, "GET", npmTarball(name, "2.0.0"), 404)
	// Even after withdrawal the first repository reserves this package name.
	raw, err := json.Marshal(npmIndex{Name: name, Time: map[string]string{"1.0.0": "withdrawn"}, Versions: map[string]npmManifest{}, Tags: map[string]string{}})
	require.NoError(t, err)
	require.NoError(t, f.store(t, "leaf").Save(t.Context(), ".meta/npm/"+name+".json", raw, true))
	f.call(t, "GET", name, 404)
	f.call(t, "GET", npmTarball(name, "1.0.0"), 404)
	f.call(t, "GET", npmTarball(name, "2.0.0"), 404)
}

func TestLinkedWarmedNPM(t *testing.T) {
	f := makeLinks(t, "npm")
	repo := f.repos["npm/leaf"]
	repo.Upstream = &upstream{URL: "https://source.test/packages/"}
	repo.AllowDelete, repo.Publish = false, false
	require.NoError(t, repo.configureCache())
	f.repos["npm/leaf"] = repo
	// Linked requests cannot fill the cache. No Redis or remote server exists.
	f.call(t, "GET", cacheNPMName, 404)
	store := f.store(t, "leaf")
	ctx := t.Context()
	payload := []byte("archive")
	raw := []byte(cacheNPMPackument(repo.Upstream.URL+cacheNPMTarball, sha512.Sum512(payload)))
	key := repo.indexCacheKey(cacheNPMName)
	require.NoError(t, store.Save(ctx, ".meta/"+key, raw, true))
	stamp := func(when time.Time) {
		checked, err := json.Marshal(cacheStamp{Digest: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), Checked: when.Unix()})
		require.NoError(t, err)
		require.NoError(t, store.Save(ctx, ".meta/.checked/"+key, checked, true))
	}
	stamp(time.Now())
	index := f.call(t, "GET", cacheNPMName, 200)
	require.Contains(t, index.Body.String(), f.repos["npm/front"].root()+cacheNPMTarball)
	require.NotContains(t, index.Body.String(), "source.test")
	f.call(t, "GET", cacheNPMTarball, 404)
	require.NoError(t, store.Save(ctx, repo.cachePrefix()+cacheNPMTarball, payload, false))
	require.Equal(t, payload, f.call(t, "GET", cacheNPMTarball, 200).Body.Bytes())
	stamp(time.Now().Add(-time.Hour))
	f.call(t, "GET", cacheNPMName, 502)
}

func TestLinkedCargoOrderAndOwnership(t *testing.T) {
	f := makeLinks(t, "cargo")
	publish := func(project, version string) []byte {
		crate := cargoTestArchive(t, "Fixture", version, "src/lib.rs")
		body := cargoTestPayload(fmt.Sprintf(`{"name":"Fixture","vers":%q,"deps":[]}`, version), crate)
		require.Equal(t, 200, cargoTestRequest(t, f.store(t, project), "PUT", "api/v1/crates/new", body).Code)
		return crate
	}
	leaf := publish("leaf", "1.2.3")
	last := publish("last", "2.0.0")
	require.Contains(t, f.call(t, "GET", "config.json", 200).Body.String(), f.repos["cargo/front"].root()+"crates")
	require.Contains(t, f.call(t, "GET", "fi/xt/fixture", 200).Body.String(), `"vers":"1.2.3"`)
	require.Contains(t, f.call(t, "GET", "api/v1/crates/Fixture/owners", 200).Body.String(), `"harbor:leaf"`)
	require.Equal(t, leaf, f.call(t, "GET", "crates/Fixture/1.2.3/download", 200).Body.Bytes())
	f.call(t, "GET", "crates/Fixture/2.0.0/download", 404)
	f.actor.deny = "/project/8/repository"
	require.Contains(t, f.call(t, "GET", "api/v1/crates/Fixture/owners", 200).Body.String(), `"harbor:last"`)
	require.Equal(t, last, f.call(t, "GET", "crates/Fixture/2.0.0/download", 200).Body.Bytes())
	f.call(t, "GET", "crates/Fixture/1.2.3/download", 404)
	f.actor.deny = ""
	shadowed := f.repos["cargo/leaf"]
	shadowed.robotName = "robot$wrong+reader"
	f.repos["cargo/leaf"] = shadowed
	f.call(t, "GET", "fi/xt/fixture", 502)
}
