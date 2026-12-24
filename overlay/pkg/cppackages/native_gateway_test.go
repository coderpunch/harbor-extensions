// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/common/models"
	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/common/security/local"
	robotctx "github.com/goharbor/harbor/src/common/security/robot"
	"github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/lib/config"
	"github.com/goharbor/harbor/src/pkg/robot/model"
)

func TestNativeBindings(t *testing.T) {
	cfg := func(fmtName, storage, name string, seed bool) (repositories, error) {
		header := "Basic " + base64.StdEncoding.EncodeToString([]byte(name+":dummy"))
		auth := file(t, header)
		return load(file(t, fmt.Sprintf(`{"repositories":[{"project":"demo","project_id":7,"format":%q,"storage":%q,"seed":%t,"url":"https://harbor.test/","authorization_file":%q}]}`, fmtName, storage, seed, auth)))
	}
	for _, format := range []string{"go", "homebrew", "nix"} {
		repos, err := cfg(format, "harbor", "robot$demo+storage", true)
		require.NoError(t, err)
		require.True(t, repos[format+"/demo"].Seed)
	}
	for _, format := range []string{"npm", "pypi", "cargo", "maven"} {
		_, err := cfg(format, "harbor", "robot$demo+storage", true)
		require.Error(t, err)
	}
	for _, storage := range []string{"", "external", "unknown"} {
		_, err := cfg("go", storage, "robot$demo+storage", true)
		require.Error(t, err)
	}
	_, err := cfg("go", "harbor", "admin", true)
	require.Error(t, err)
}

func TestNativeSeeder(t *testing.T) {
	require.True(t, maySeed(local.NewSecurityContext(&models.User{SysAdminFlag: true}), 7))
	require.False(t, maySeed(local.NewSecurityContext(&models.User{}), 7))
	p := &robot.Robot{Robot: model.Robot{ProjectID: 7}, Level: robot.LEVELPROJECT}
	require.True(t, maySeed(robotctx.NewSecurityContext(p), 7))
	require.False(t, maySeed(robotctx.NewSecurityContext(p), 8))
	p.Level = robot.LEVELSYSTEM
	require.False(t, maySeed(robotctx.NewSecurityContext(p), 7))
}

func TestNativeRoute(t *testing.T) {
	old := config.DefaultCfgManager
	t.Cleanup(func() { config.DefaultCfgManager = old })
	config.InitWithSettings(map[string]any{common.RobotNamePrefix: "robot$"})
	repo := repository{Project: "demo", ID: 7, Format: "go", Seed: true, Storage: "harbor", robotName: "robot$demo+storage"}
	repos := repositories{"go/demo": repo}
	for _, tc := range []struct {
		path   string
		action rbac.Action
		want   int
	}{
		{"_seed/version", rbac.ActionPull, 403}, {"version", rbac.ActionPush, 405},
	} {
		req := request("PUT", "go/demo/"+tc.path, tc.action)
		w := httptest.NewRecorder()
		repos.serve(w, req, findProject, nil)
		require.Equal(t, tc.want, w.Code)
	}
	repo.robotName = "robot$other+storage"
	repos["go/demo"] = repo
	w := httptest.NewRecorder()
	repos.serve(w, request("GET", "go/demo/version", rbac.ActionPull), findProject, nil)
	require.Equal(t, 503, w.Code)
}

func TestNativeTree(t *testing.T) {
	client := registryFixture(t, registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	store := nativeStore{registry: client, repo: testOCIRepo}
	var locked bool
	lease := func(context.Context, string) (func(), error) {
		if locked {
			return nil, errWriterBusy
		}
		locked = true
		return func() { locked = false }, nil
	}
	repo := repository{Format: "go", Project: "demo", Storage: "harbor"}
	call := func(method, path, data, checksum, bytes string, want int) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/", strings.NewReader(data))
		if checksum != "" {
			r.Header.Set("X-Checksum-Sha256", checksum)
		}
		if bytes != "" {
			r.Header.Set("Range", bytes)
		}
		w := httptest.NewRecorder()
		repo.serveNative(w, r, path, strings.HasPrefix(path, "_seed/"), store, lease)
		require.Equal(t, want, w.Code, path)
		return w
	}
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	const path = "example.org/pkg/@v/v1.0.0.zip"
	const seed = "_seed/" + path
	const body = "PK\x03\x04payload"
	call("GET", path, "", "", "", 404)
	call("PUT", seed, body, "", "", 400)
	call("PUT", seed, body, sum("tampered"), "", 400)
	call("PUT", seed, body, sum(body), "", 201)
	call("PUT", seed, body, sum(body), "", 201)
	call("PUT", seed, "change", sum("change"), "", 409)
	require.Equal(t, body, call("GET", path, "", "", "", 200).Body.String())
	head := call("HEAD", path, "", "", "", 200)
	require.Empty(t, head.Body.String())
	require.Equal(t, sum(body), head.Header().Get("X-Checksum-Sha256"))
	require.Equal(t, body[4:9], call("GET", path, "", "", "bytes=4-8", 206).Body.String())
	call("GET", path, "", "", "bytes=8-9,10-11", 416)
	require.False(t, locked)
	locked = true
	call("PUT", seed, body, sum(body), "", 409)
	locked = false
	for _, v := range []string{"v1.0.0", "v1.1.0"} {
		call("PUT", "_seed/example.org/pkg/@v/list", v, sum(v), "", 201)
		require.Equal(t, v, call("GET", "example.org/pkg/@v/list", "", "", "", 200).Body.String())
	}
	for _, pair := range [][2]string{{"maven", "org/pkg/maven-metadata.xml.sha1"}, {"homebrew", "bottles.json"}, {"go", "mod/@latest"}} {
		require.True(t, strings.HasPrefix(objectTag(treeKey(pair[0], pair[1])), "m-"))
	}
	require.True(t, strings.HasPrefix(objectTag(treeKey("nix", "nar/abc.nar.xz")), "p-"))
}

type corruptRegistry struct{ objectRegistry }

func (corruptRegistry) lookup(context.Context, string, string, string) (blobInfo, error) {
	return blobInfo{Size: 4, Digest: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("good")))}, nil
}
func (corruptRegistry) download(_ context.Context, _ string, _ blobInfo, w io.Writer) error {
	_, err := io.WriteString(w, "oops")
	return err
}
func TestNativeNoPartialData(t *testing.T) {
	s := nativeStore{registry: corruptRegistry{}}
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Range", "bytes=1-2")
	w := httptest.NewRecorder()
	s.serveFile(w, req, "payload")
	require.Equal(t, 502, w.Code)
	require.Empty(t, w.Header().Get("X-Checksum-Sha256"))
	require.NotContains(t, w.Body.String(), "op")
	_, err := s.Load(t.Context(), "payload", 3)
	require.True(t, errors.Is(err, errIntegrity))
}

type packageEditor struct{ principal }

func (p packageEditor) Can(ctx context.Context, a rbac.Action, resource rbac.Resource) bool {
	return p.principal.Can(ctx, a, resource) || a == rbac.ActionDelete && resource == "/project/7/repository"
}

func TestNativePackagePermissions(t *testing.T) {
	old := config.DefaultCfgManager
	t.Cleanup(func() { config.DefaultCfgManager = old })
	config.InitWithSettings(map[string]any{common.RobotNamePrefix: "robot$"})
	// No storage robot is provided. A 503 indicates the request passed both
	// the method and permission checks without any registry or Redis access.
	const allowed = 503
	db, _ := trialChecksumDB(t)
	repos := repositories{
		"npm/demo": {Project: "demo", ID: 7, Format: "npm", Storage: "harbor", Publish: true, AllowDelete: true},
		"go/demo":  {Project: "demo", ID: 7, Format: "go", Storage: "harbor", Upstream: &upstream{SumDB: db}},
	}
	requestCode := func(method, path string, a rbac.Action, extraDelete bool) int {
		r := request(method, path, a)
		if extraDelete {
			r = r.WithContext(security.NewContext(r.Context(), packageEditor{principal{action: a}}))
		}
		w := httptest.NewRecorder()
		repos.serve(w, r, findProject, nil)
		return w.Code
	}
	rev := "/-rev/" + strings.Repeat("b", 64)
	const name = "npm/demo/@scope%2Ffixture"
	const tags = "npm/demo/-/package/@scope%2Ffixture/dist-tags"
	for _, tc := range []struct {
		method, path string
		action       rbac.Action
		extraDelete  bool
		want         int
	}{
		{"GET", name + "?write=true", rbac.ActionPull, false, allowed},
		{"GET", name + "?write=true&redirect=x", rbac.ActionPull, false, 400},
		{"GET", name + "?write=true", rbac.ActionPush, false, 403},
		{"PUT", name + rev, rbac.ActionPush, false, 403},
		{"PUT", name + rev, rbac.ActionDelete, false, 403},
		{"PUT", name + rev, rbac.ActionPush, true, allowed},
		{"DELETE", name + rev, rbac.ActionPush, false, 403},
		{"DELETE", name + rev, rbac.ActionDelete, false, allowed},
		{"DELETE", name + "/-/fixture-1.0.0.tgz" + rev, rbac.ActionDelete, false, allowed},
		{"DELETE", name + "/-/fixture-1.0.0.tgz" + rev, rbac.ActionPush, false, 403},
		{"DELETE", name + "/-rev/invalid", rbac.ActionDelete, false, 405},
		{"GET", tags, rbac.ActionPull, false, allowed},
		{"HEAD", tags, rbac.ActionPush, false, 403},
		{"PUT", tags + "/beta", rbac.ActionPush, false, allowed},
		{"DELETE", tags + "/beta", rbac.ActionPush, false, 403},
		{"DELETE", tags + "/beta", rbac.ActionDelete, false, 403},
		{"DELETE", tags + "/beta", rbac.ActionPush, true, allowed},
		{"GET", "npm/demo/-/user", rbac.ActionPull, false, 404},
		{"GET", "go-sumdb/demo/supported", rbac.ActionPull, false, allowed},
		{"GET", "go/demo/sumdb/other.test/supported", rbac.ActionPull, false, 403},
		{"GET", "go-sumdb/demo/latest", rbac.ActionPush, false, 403},
		{"DELETE", "go-sumdb/demo/latest", rbac.ActionDelete, false, 403},
		{"PUT", "go/demo/" + db.prefix + "latest", rbac.ActionPush, false, 403},
	} {
		require.Equal(t, tc.want, requestCode(tc.method, tc.path, tc.action, tc.extraDelete), "%s %s", tc.method, tc.path)
	}
	repo := repos["npm/demo"]
	repo.AllowDelete = false
	repos["npm/demo"] = repo
	require.Equal(t, 405, requestCode("DELETE", name+rev, rbac.ActionDelete, false))
	require.Equal(t, 400, requestCode("GET", name+"?write=true", rbac.ActionPull, false))
	require.Equal(t, 404, requestCode("PUT", tags+"/beta", rbac.ActionPush, false))
}

func TestNPMChangesConfig(t *testing.T) {
	robot := file(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("robot$demo+packages:dummy")))
	cfg := fmt.Sprintf(`{"repositories":[{"format":"npm","project":"demo","project_id":7,"storage":"harbor","url":"https://core.test/","authorization_file":%q,"publish":true,"allow_delete":true}]}`, robot)
	_, err := load(file(t, cfg))
	require.NoError(t, err)
	for _, bad := range []string{
		strings.Replace(cfg, `"npm"`, `"pypi"`, 1),
		strings.Replace(cfg, `"harbor"`, `"external"`, 1),
		strings.Replace(cfg, `"publish":true`, `"publish":false`, 1),
		strings.Replace(cfg, `"publish":true`, `"upstream":{"url":"https://public.test/"}`, 1),
	} {
		_, err := load(file(t, bad))
		require.Error(t, err)
	}
}
