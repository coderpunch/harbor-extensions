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
	"github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/core/service/token"
	"github.com/goharbor/harbor/src/lib"
	"github.com/goharbor/harbor/src/lib/config"
	_ "github.com/goharbor/harbor/src/pkg/config/inmemory"
	"github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/goharbor/harbor/src/pkg/project/models"
	"github.com/goharbor/harbor/src/pkg/registry"
	"github.com/goharbor/harbor/src/pkg/robot/model"
	v2 "github.com/goharbor/harbor/src/pkg/token/claims/v2"
	"github.com/goharbor/harbor/src/server/middleware"
	"github.com/goharbor/harbor/src/server/middleware/artifactinfo"
	links "github.com/goharbor/harbor/src/server/middleware/cplinks"
	auth "github.com/goharbor/harbor/src/server/middleware/security"
	"github.com/goharbor/harbor/src/server/middleware/v2auth"
	"github.com/goharbor/harbor/src/server/router"
	mockproject "github.com/goharbor/harbor/src/testing/controller/project"
	mockregistry "github.com/goharbor/harbor/src/testing/pkg/registry"
)

func TestLinkedGrantExchange(t *testing.T) {
	// Isolate Core's startup settings and global controllers from the other suites.
	const fixtures = "../../../core/service/token/test/"
	if os.Getenv("CP_LINKS_EXCHANGE_TEST") == "" {
		path := t.TempDir() + "/links.json"
		require.NoError(t, os.WriteFile(path, []byte(`{"projects":{"demo":["base","secret"]}}`), 0600))
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestLinkedGrantExchange$")
		cmd.Env = append(os.Environ(), "CP_LINKS_EXCHANGE_TEST=1", "HARBOR_LINKED_PROJECTS_CONFIG="+path, "TOKEN_PRIVATE_KEY_PATH="+fixtures+"private_key.pem")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		require.NoError(t, cmd.Run())
		return
	}

	config.InitWithSettings(map[string]any{common.AUTHMode: common.DBAuth, common.TokenExpiration: 30})
	token.InitCreators()
	projects := mockproject.NewController(t)
	project.Ctl = projects
	reader := &robot.Robot{Robot: model.Robot{ID: 7, Name: "robot$reader", ExpiresAt: -1}, Level: robot.LEVELSYSTEM}
	for i, name := range []string{"demo", "base", "secret"} {
		p := &models.Project{ProjectID: int64(i + 1), Name: name}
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
	ctx := security.NewContext(t.Context(), robotctx.NewSecurityContext(reader))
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
	require.Equal(t, map[string][]int64{"demo/app": {1, 2}}, claims.Linked)

	digest := "sha256:" + strings.Repeat("a", 64)
	store := mockregistry.NewClient(t)
	registry.Cli = store
	store.On("BlobExist", "demo/app", digest).Return(false, nil).Once()
	store.On("BlobExist", "base/app", digest).Return(true, nil).Once()
	handler := middleware.Chain(artifactinfo.Middleware(), auth.Middleware(), v2auth.Middleware(), links.Middleware())(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "demo", cplinks.Origin(r.Context()))
		require.Equal(t, "base/app", lib.GetArtifactInfo(r.Context()).Repository)
		require.Equal(t, "/v2/base/app/blobs/"+digest, r.URL.Path)
		w.WriteHeader(http.StatusOK)
	}))
	for _, tc := range []struct {
		repo string
		want int
	}{
		{"demo/app", 200}, {"base/app", 401}, {"secret/app", 401},
	} {
		input := beego.NewContext().Input
		input.SetParam(":splat", tc.repo)
		input.SetParam(":digest", digest)
		ctx := context.WithValue(t.Context(), router.ContextKeyInput{}, input)
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/v2/"+tc.repo+"/blobs/"+digest, nil)
		req.Header.Set("Authorization", "Bearer "+out.Token)
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		require.Equal(t, tc.want, rr.Code, tc.repo)
	}
}
