// SPDX-License-Identifier: Apache-2.0

package cplinks_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/beego/beego/v2/server/web"
	beego "github.com/beego/beego/v2/server/web/context"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common"
	cm "github.com/goharbor/harbor/src/common/models"
	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	robotctx "github.com/goharbor/harbor/src/common/security/robot"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/controller/repository"
	"github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/core/service/token"
	"github.com/goharbor/harbor/src/lib"
	"github.com/goharbor/harbor/src/lib/config"
	_ "github.com/goharbor/harbor/src/pkg/config/inmemory"
	"github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/goharbor/harbor/src/pkg/project/models"
	"github.com/goharbor/harbor/src/pkg/registry"
	repomodel "github.com/goharbor/harbor/src/pkg/repository/model"
	"github.com/goharbor/harbor/src/pkg/robot/model"
	v2 "github.com/goharbor/harbor/src/pkg/token/claims/v2"
	"github.com/goharbor/harbor/src/server/middleware"
	"github.com/goharbor/harbor/src/server/middleware/artifactinfo"
	links "github.com/goharbor/harbor/src/server/middleware/cplinks"
	auth "github.com/goharbor/harbor/src/server/middleware/security"
	"github.com/goharbor/harbor/src/server/middleware/v2auth"
	"github.com/goharbor/harbor/src/server/router"
	mockproject "github.com/goharbor/harbor/src/testing/controller/project"
	mockrepo "github.com/goharbor/harbor/src/testing/controller/repository"
	mockregistry "github.com/goharbor/harbor/src/testing/pkg/registry"
)

func TestLinkedGrantExchange(t *testing.T) {
	// Isolate Core's startup settings and global controllers from the other suites.
	const fixtures = "../../../core/service/token/test/"
	if os.Getenv("CP_LINKS_EXCHANGE_TEST") == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLinkedGrantExchange$")
		// Exercise runtime links with no project graph present at startup.
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(entry, "HARBOR_LINKED_PROJECTS_CONFIG=") {
				cmd.Env = append(cmd.Env, entry)
			}
		}
		cmd.Env = append(cmd.Env, "CP_LINKS_EXCHANGE_TEST=1", "TOKEN_PRIVATE_KEY_PATH="+fixtures+"private_key.pem")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		require.NoError(t, cmd.Run())
		return
	}

	config.InitWithSettings(map[string]any{common.AUTHMode: common.DBAuth, common.TokenExpiration: 30})
	token.InitCreators()
	projects := mockproject.NewController(t)
	project.Ctl = projects
	reader := &robot.Robot{Robot: model.Robot{ID: 7, Name: "robot$reader", ExpiresAt: -1}, Level: robot.LEVELSYSTEM}
	// The robot may read forbidden directly, but cannot traverse secret to reach it.
	for i, name := range []string{"demo", "base", "downstream", "secret", "forbidden"} {
		p := &models.Project{ProjectID: int64(i + 1), Name: name}
		if name == "downstream" {
			p.RegistryID = 9
			p.Metadata = map[string]string{models.ProMetaProxyCacheFilterPattern: "app"}
		}
		projects.On("GetByName", mock.Anything, name).Return(p, nil).Maybe()
		projects.On("Get", mock.Anything, name).Return(p, nil).Maybe()
		projects.On("Get", mock.Anything, p.ProjectID).Return(p, nil).Maybe()
		projects.On("Get", mock.Anything, p.ProjectID, mock.Anything).Return(p, nil).Maybe()
		if name != "secret" {
			reader.Permissions = append(reader.Permissions, &robot.Permission{
				Scope: fmt.Sprintf("/project/%d", p.ProjectID), Kind: "project", Namespace: name,
				Access: []*types.Policy{{Resource: rbac.ResourceRepository, Action: rbac.ActionPull, Effect: types.EffectAllow}},
			})
		}
	}
	routes := web.NewControllerRegister()
	routes.Add("/service/token", &token.Handler{})
	graph, err := cplinks.WithConfig(t.Context(), []byte(`{"projects":{"demo":["base","secret"],"base":["downstream"],"secret":["forbidden"]}}`))
	require.NoError(t, err)
	ctx := security.NewContext(graph, robotctx.NewSecurityContext(reader))
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/service/token?service=harbor-registry&scope=repository:demo/app:pull", nil)
	rr := httptest.NewRecorder()
	routes.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)
	var out cm.Token
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
	cert, err := os.ReadFile(fixtures + "root.crt")
	require.NoError(t, err)
	key, err := jwt.ParseRSAPublicKeyFromPEM(cert)
	require.NoError(t, err)
	var claims v2.Claims
	_, err = jwt.ParseWithClaims(out.Token, &claims, func(*jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(token.Registry))
	require.NoError(t, err)
	require.Len(t, claims.Access, 1)
	require.Equal(t, "demo/app", claims.Access[0].Name)
	require.Equal(t, map[string][]int64{"demo/app": {1, 2, 3}}, claims.Linked)

	digest := "sha256:" + strings.Repeat("a", 64)
	records := mockrepo.NewController(t)
	repository.Ctl = records
	records.On("GetByName", mock.Anything, "downstream/app").Return(&repomodel.RepoRecord{Name: "downstream/app", ProjectID: 3, RepositoryID: 40}, nil).Once()
	store := mockregistry.NewClient(t)
	registry.Cli = store
	store.On("BlobExist", "demo/app", digest).Return(false, nil).Once()
	store.On("BlobExist", "base/app", digest).Return(false, nil).Once()
	store.On("BlobExist", "downstream/app", digest).Return(true, nil).Once()
	handler := middleware.Chain(artifactinfo.Middleware(), auth.Middleware(), v2auth.Middleware(), links.Middleware())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if lib.GetArtifactInfo(r.Context()).Repository == "demo/app" {
			// Simulate the local miss after a link is withdrawn.
			w.WriteHeader(http.StatusNotFound)
			return
		}
		require.Equal(t, []string{"demo", "base"}, cplinks.Origins(r.Context()))
		require.Equal(t, "downstream/app", lib.GetArtifactInfo(r.Context()).Repository)
		require.Equal(t, "/v2/downstream/app/blobs/"+digest, r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	// Reuse the signed token after a graph change. An existing leaf grant
	// cannot authorize a new path through a denied intermediate project.
	changed, err := cplinks.WithConfig(t.Context(), []byte(`{"projects":{"demo":["secret"],"secret":["downstream"]}}`))
	require.NoError(t, err)
	for _, tc := range []struct {
		graph context.Context
		repo  string
		want  int
	}{
		{graph, "demo/app", 200},
		{graph, "base/app", 401},
		{graph, "downstream/app", 401},
		{graph, "secret/app", 401},
		{graph, "forbidden/app", 401},
		{changed, "demo/app", 404},
	} {
		input := beego.NewContext().Input
		input.SetParam(":splat", tc.repo)
		input.SetParam(":digest", digest)
		ctx := context.WithValue(tc.graph, router.ContextKeyInput{}, input)
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v2/"+tc.repo+"/blobs/"+digest, nil)
		req.Header.Set("Authorization", "Bearer "+out.Token)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		require.Equal(t, tc.want, rr.Code, tc.repo)
	}
}
