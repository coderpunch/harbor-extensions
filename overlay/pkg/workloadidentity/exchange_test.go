// SPDX-License-Identifier: Apache-2.0

package workloadidentity_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/beego/beego/v2/server/web"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common"
	cm "github.com/goharbor/harbor/src/common/models"
	"github.com/goharbor/harbor/src/common/rbac"
	ctxsecurity "github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/common/security/local"
	"github.com/goharbor/harbor/src/controller/project"
	"github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/core/service/token"
	"github.com/goharbor/harbor/src/lib/config"
	_ "github.com/goharbor/harbor/src/pkg/config/inmemory"
	"github.com/goharbor/harbor/src/pkg/permission/types"
	"github.com/goharbor/harbor/src/pkg/project/models"
	robotmanager "github.com/goharbor/harbor/src/pkg/robot"
	"github.com/goharbor/harbor/src/pkg/robot/model"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
	"github.com/goharbor/harbor/src/server/middleware/security"
	v2handler "github.com/goharbor/harbor/src/server/v2.0/handler"
	mockproject "github.com/goharbor/harbor/src/testing/controller/project"
	mockrobot "github.com/goharbor/harbor/src/testing/controller/robot"
	testmgr "github.com/goharbor/harbor/src/testing/pkg/robot"
)

const fixtures = "../../core/service/token/test/"

// Core reads its trust settings at process startup. Run the server side in a
// child with a temporary TLS root, the upstream test signer and no live DB.
func TestWorkloadExchange(t *testing.T) {
	if dir := os.Getenv("WI_EXCHANGE_TEST_DIR"); dir != "" {
		checkExchange(t, dir)
		return
	}
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, Use: "sig", Algorithm: "RS256", KeyID: "test"},
		}})
	}))
	defer server.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, os.WriteFile(dir+"/ca.crt", ca, 0600))
	cfg := fmt.Sprintf(`{"secretless_prefix":"federated-","bindings":[{
   "username":"wi-reader","issuer":"https://issuer.example","jwks_url":"%s/keys",
   "subject":"system:serviceaccount:build:reader","audience":"harbor",
   "robot_id":12,"robot_name":"robot$demo+reader","federated_only":true
 }]}`, server.URL)
	require.NoError(t, os.WriteFile(dir+"/config", []byte(cfg), 0600))
	for _, aud := range []string{"harbor", "other"} {
		now := time.Now().Unix()
		id := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
			"iat": now - 1, "exp": now + 240, "iss": "https://issuer.example",
			"sub": "system:serviceaccount:build:reader", "aud": []string{aud},
		})
		id.Header["kid"] = "test"
		raw, err := id.SignedString(key)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(dir+"/"+aud, []byte(raw), 0600))
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWorkloadExchange$", "-test.v")
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+dir+"/ca.crt",
		"HARBOR_WORKLOAD_IDENTITY_CONFIG="+dir+"/config", "WI_EXCHANGE_TEST_DIR="+dir,
		"TOKEN_PRIVATE_KEY_PATH="+fixtures+"private_key.pem")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Run())
}

func checkExchange(t *testing.T, dir string) {
	config.InitWithSettings(map[string]any{common.AUTHMode: common.DBAuth, common.TokenExpiration: 30})
	token.InitCreators()
	t.Run("admin policy", checkIdentityAdmin)
	t.Run("create without credential", func(t *testing.T) {
		original := robotmanager.Mgr
		t.Cleanup(func() { robotmanager.Mgr = original })
		mgr := testmgr.NewManager(t)
		robotmanager.Mgr = mgr
		mgr.On("Create", mock.Anything, mock.MatchedBy(func(r *model.Robot) bool {
			return r.Name == "demo+federated-agent" && r.Secret == workloadidentity.NoSecret && r.Salt == ""
		})).Return(int64(27), nil).Once()
		id, pwd, err := robot.NewController().Create(t.Context(), &robot.Robot{
			Robot:       model.Robot{Name: "federated-agent", Visible: true, ProjectID: 1, Duration: -1},
			ProjectName: "demo", Level: robot.LEVELPROJECT,
		})
		require.NoError(t, err)
		require.Equal(t, int64(27), id)
		require.Empty(t, pwd)
	})
	projects := mockproject.NewController(t)
	project.Ctl = projects
	for i, name := range []string{"demo", "other"} {
		p := &models.Project{ProjectID: int64(i + 1), Name: name}
		projects.On("GetByName", mock.Anything, name).Return(p, nil)
		projects.On("Get", mock.Anything, p.ProjectID, mock.Anything).Return(p, nil)
	}
	robots := mockrobot.NewController(t)
	robot.Ctl = robots
	reader := &robot.Robot{
		Robot:    model.Robot{ID: 12, Name: "robot$demo+reader", ProjectID: 1, ExpiresAt: -1, Visible: true},
		Editable: true, Level: robot.LEVELPROJECT,
		Permissions: []*robot.Permission{{
			Scope: "/project/1", Kind: "project", Namespace: "demo",
			Access: []*types.Policy{{Resource: rbac.ResourceRepository, Action: rbac.ActionPull, Effect: types.EffectAllow}},
		}},
	}
	robots.On("Get", mock.Anything, reader.ID, &robot.Option{WithPermission: true}).Return(reader, nil)
	t.Run("deny mapped robot secret refresh", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPatch, "/api/v2.0/robots/12", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		sc := local.NewSecurityContext(&cm.User{SysAdminFlag: true})
		rr := httptest.NewRecorder()
		v2handler.New().ServeHTTP(rr, req.WithContext(ctxsecurity.NewContext(req.Context(), sc)))
		require.Equal(t, http.StatusForbidden, rr.Code)
		require.Contains(t, rr.Body.String(), "static credentials are disabled")
	})
	crt, err := os.ReadFile(fixtures + "root.crt")
	require.NoError(t, err)
	key, err := jwt.ParseRSAPublicKeyFromPEM(crt)
	require.NoError(t, err)
	routes := web.NewControllerRegister()
	routes.Add("/service/token", &token.Handler{})
	handler := security.Middleware()(routes)
	t.Run("runtime identity and pauses", func(t *testing.T) {
		raw, err := os.ReadFile(dir + "/harbor")
		require.NoError(t, err)
		current := string(workloadidentity.Active().Configuration())
		var cfg struct {
			SecretlessPrefix string           `json:"secretless_prefix"`
			Bindings         []map[string]any `json:"bindings"`
		}
		require.NoError(t, json.Unmarshal([]byte(current), &cfg))
		cfg.Bindings[0]["username"] = "wi-renamed"
		added := maps.Clone(cfg.Bindings[0])
		added["username"], added["robot_id"], added["robot_name"] = "wi-backup", 13, "robot$demo+backup"
		cfg.Bindings = append(cfg.Bindings, added)
		encode := func() string {
			data, err := json.Marshal(cfg)
			require.NoError(t, err)
			return string(data)
		}
		document := encode()
		ctx, err := workloadidentity.WithConfig(t.Context(), []byte(document))
		require.NoError(t, err)
		expect := func(ctx context.Context, username string, code int) {
			t.Helper()
			req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/service/token?service=harbor-registry&scope=repository:demo/app:pull", nil)
			req.SetBasicAuth(username, string(raw))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			require.Equal(t, code, rr.Code, username)
			require.Empty(t, req.Header.Get("Authorization"))
		}
		expect(ctx, "wi-renamed", 200)
		expect(ctx, "wi-reader", 401)
		paused := workloadidentity.WithExchangeDisabled(ctx)
		expect(paused, "wi-renamed", 401)
		expect(paused, reader.Name, 401)
		expect(paused, "robot$demo+backup", 401)
		cfg.Bindings[0]["disabled"] = true
		disabled := encode()
		suspended, err := workloadidentity.WithConfig(ctx, []byte(disabled))
		require.NoError(t, err)
		expect(suspended, "wi-renamed", 401)
		expect(suspended, reader.Name, 401)
		expect(t.Context(), "wi-renamed", 401)

		backup := *reader
		backup.Name, backup.ID = "robot$demo+backup", 13
		robots.On("Get", mock.Anything, backup.ID, &robot.Option{WithPermission: true}).Return(&backup, nil)
		admin := ctxsecurity.NewContext(paused, local.NewSecurityContext(&cm.User{SysAdminFlag: true}))
		req := httptest.NewRequestWithContext(admin, http.MethodPatch, "/api/v2.0/robots/13", strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		v2handler.New().ServeHTTP(rr, req)
		require.Equal(t, http.StatusForbidden, rr.Code)
		require.Contains(t, rr.Body.String(), "static credentials are disabled")

		policy := func(method, body string) *httptest.ResponseRecorder {
			req := httptest.NewRequestWithContext(admin, method, "/api/cp/v1/identity", strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			security.WorkloadIdentityAdmin(rr, req)
			return rr
		}
		view := policy("GET", "")
		require.Equal(t, 200, view.Code)
		require.JSONEq(t, `{"enabled":false,"mounted":true,"exchange_disabled":true,"config":`+document+`}`, view.Body.String())
		require.Equal(t, 200, policy("POST", `{"override":`+disabled+`}`).Code)
		require.Equal(t, 400, policy("POST", `{"override":`+current+`}`).Code)
		untrusted := strings.Replace(document, "issuer.example", "new.example", 1)
		require.Equal(t, 400, policy("POST", `{"override":`+untrusted+`}`).Code)
		require.Equal(t, 200, policy("POST", `{"config":`+untrusted+`}`).Code)
		require.Equal(t, view.Body.String(), policy("GET", "").Body.String())
	})
	t.Run("mapped static secret rejected", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/service/token?service=harbor-registry", nil)
		req.SetBasicAuth(reader.Name, "any-static-secret")
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		require.Equal(t, http.StatusUnauthorized, rr.Code)
		require.Empty(t, req.Header.Get("Authorization"))
	})
	for _, tc := range []struct {
		name, audience, repo string
		disabled             bool
		code                 int
		actions              []string
	}{
		{"pull only", "harbor", "demo", false, 200, []string{"pull"}},
		{"other project", "harbor", "other", false, 200, []string{}},
		{"wrong audience", "other", "demo", false, 401, nil},
		{"revoked robot", "harbor", "demo", true, 401, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader.Disabled = tc.disabled
			req := httptest.NewRequest(http.MethodGet, "/service/token?service=harbor-registry&scope=repository:"+tc.repo+"/app:pull,push", nil)
			raw, err := os.ReadFile(dir + "/" + tc.audience)
			require.NoError(t, err)
			req.SetBasicAuth("wi-reader", string(raw))
			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)
			require.Equal(t, tc.code, rr.Code)
			if tc.code != 200 {
				return
			}
			var out cm.Token
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &out))
			require.LessOrEqual(t, out.ExpiresIn, 240)
			require.Positive(t, out.ExpiresIn)
			var claims struct {
				jwt.RegisteredClaims
				Access []struct {
					Actions []string `json:"actions"`
				} `json:"access"`
			}
			_, err = jwt.ParseWithClaims(out.Token, &claims, func(*jwt.Token) (any, error) { return key, nil },
				jwt.WithValidMethods([]string{"RS256"}), jwt.WithAudience(token.Registry), jwt.WithSubject(reader.Name))
			require.NoError(t, err)
			require.Equal(t, int64(out.ExpiresIn), claims.ExpiresAt.Unix()-claims.IssuedAt.Unix())
			require.Len(t, claims.Access, 1)
			require.Equal(t, tc.actions, claims.Access[0].Actions)
		})
	}
}

func checkIdentityAdmin(t *testing.T) {
	const path = "/api/cp/v1/identity"
	request := func(admin bool, method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req = req.WithContext(ctxsecurity.NewContext(req.Context(), local.NewSecurityContext(&cm.User{SysAdminFlag: admin})))
		w := httptest.NewRecorder()
		security.WorkloadIdentityAdmin(w, req)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		return w
	}
	require.Equal(t, 403, request(false, "GET", "").Code)
	require.Equal(t, 403, request(false, "POST", `{"username":"wi-reader"}`).Code)
	view := request(true, "GET", "")
	require.Equal(t, 200, view.Code)
	require.Contains(t, view.Body.String(), `"secretless_prefix":"federated-"`)
	require.Contains(t, view.Body.String(), `"federated_only":true`)
	require.Equal(t, 405, request(true, "PUT", "").Code)
	require.Equal(t, 400, request(true, "POST", `{"username":"wi-reader","config":{}}`).Code)
	require.Equal(t, 400, request(true, "POST", `{"url":"https://other.example/"}`).Code)
	require.Equal(t, 400, request(true, "POST", `{"config":{"bindings":[]}}`).Code)
	proposed := request(true, "POST", `{"config":{"secretless_prefix":"custom-","bindings":[]}}`)
	require.Equal(t, 200, proposed.Code)
	require.Equal(t, view.Body.String(), request(true, "GET", "").Body.String())
	checked := request(true, "POST", `{"username":"wi-reader"}`)
	require.Equal(t, 200, checked.Code)
	require.JSONEq(t, `{"valid":true,"usable_keys":1}`, checked.Body.String())
}
