// SPDX-License-Identifier: Apache-2.0

package security

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common/security"
	robotctx "github.com/goharbor/harbor/src/common/security/robot"
	robotctl "github.com/goharbor/harbor/src/controller/robot"
	"github.com/goharbor/harbor/src/pkg/robot/model"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
	mockrobot "github.com/goharbor/harbor/src/testing/controller/robot"
)

const tokenURL = "/service/token?service=harbor-registry&scope=repository:demo/app:pull"

type testVerifier struct {
	system    bool
	projectID int64
}

func (testVerifier) APIEnabled() bool { return false }
func (testVerifier) VerifyAPI(context.Context, string, string) (workloadidentity.Target, workloadidentity.APIResult) {
	return workloadidentity.Target{}, workloadidentity.APIDenied
}

func (testVerifier) StaticBlocked(_ int64, name string, _ string) bool {
	return name == "robot$demo+locked"
}

func (v testVerifier) Verify(_ context.Context, username, password string) (workloadidentity.Target, bool) {
	target := workloadidentity.Target{ProjectID: v.projectID, ID: 7, Name: "robot$demo+ci", System: v.system}
	if v.system {
		target.Name = "robot$global-ci"
	}
	return target, username == "wi-ci" && password == "valid-jwt"
}

func TestWorkloadPassThrough(t *testing.T) {
	for _, tc := range []struct {
		name, username string
		verify         workloadVerifier
	}{
		{"disabled", "wi-ci", nil},
		{"user", "alice", testVerifier{}},
		{"robot", "robot$demo+ci", testVerifier{}},
		{"bearer", "", testVerifier{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", tokenURL, nil)
			if tc.username == "" {
				req.Header.Set("Authorization", "Bearer harbor-token")
			} else {
				req.SetBasicAuth(tc.username, "valid-jwt")
			}
			auth := req.Header.Get("Authorization")
			w := httptest.NewRecorder()
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected dispatch") })
			require.False(t, handleWorkload(w, req, next, tc.verify, mockrobot.NewController(t)))
			require.Equal(t, auth, req.Header.Get("Authorization"))
			require.Empty(t, w.Body.String())
		})
	}
}

func TestWorkloadRefusesInvalidRequests(t *testing.T) {
	for _, tc := range []struct{ name, method, url, username, password string }{
		{"locked native robot", "GET", tokenURL, "robot$demo+locked", "static-secret"},
		{"API", "GET", "/api/v2.0/users", "wi-ci", "valid-jwt"},
		{"POST", "POST", tokenURL, "wi-ci", "valid-jwt"},
		{"other service", "GET", "/service/token?service=other", "wi-ci", "valid-jwt"},
		{"missing service", "GET", "/service/token", "wi-ci", "valid-jwt"},
		{"unknown binding", "GET", tokenURL, "wi-unknown", "valid-jwt"},
		{"invalid token", "GET", tokenURL, "wi-ci", "invalid-jwt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.url, nil)
			req.SetBasicAuth(tc.username, tc.password)
			w := httptest.NewRecorder()
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected dispatch") })
			require.True(t, handleWorkload(w, req, next, testVerifier{}, mockrobot.NewController(t)))
			require.Equal(t, http.StatusUnauthorized, w.Code)
			require.NotContains(t, w.Body.String(), tc.password)
		})
	}
}

func TestWorkloadRobot(t *testing.T) {
	active := robotctl.Robot{
		Robot: model.Robot{ID: 7, Name: "robot$demo+ci", ProjectID: 3, ExpiresAt: -1, Visible: true},
		Level: robotctl.LEVELPROJECT, Editable: true,
	}
	changed := func(edit func(*robotctl.Robot)) *robotctl.Robot {
		r := active
		edit(&r)
		return &r
	}
	for _, tc := range []struct {
		name    string
		account *robotctl.Robot
		err     error
		allow   bool
	}{
		{"active", &active, nil, true},
		{"future expiry", changed(func(r *robotctl.Robot) { r.ExpiresAt = time.Now().Add(time.Hour).Unix() }), nil, true},
		{"lookup error", &active, errors.New("lookup failed"), false},
		{"missing", nil, nil, false},
		{"wrong delegated project", changed(func(r *robotctl.Robot) { r.ProjectID++ }), nil, false},
		{"wrong id", changed(func(r *robotctl.Robot) { r.ID++ }), nil, false},
		{"renamed", changed(func(r *robotctl.Robot) { r.Name = "robot$demo+other" }), nil, false},
		{"system", changed(func(r *robotctl.Robot) { r.Level = robotctl.LEVELSYSTEM; r.ProjectID = 0 }), nil, false},
		{"hidden scanner", changed(func(r *robotctl.Robot) { r.Visible = false }), nil, false},
		{"legacy", changed(func(r *robotctl.Robot) { r.Editable = false }), nil, false},
		{"disabled", changed(func(r *robotctl.Robot) { r.Disabled = true }), nil, false},
		{"expired", changed(func(r *robotctl.Robot) { r.ExpiresAt = time.Now().Unix() }), nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			robots := mockrobot.NewController(t)
			robots.On("Get", mock.Anything, int64(7), &robotctl.Option{WithPermission: true}).Return(tc.account, tc.err).Once()
			req := httptest.NewRequest("GET", tokenURL, nil)
			req.SetBasicAuth("wi-ci", "valid-jwt")
			w := httptest.NewRecorder()
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.True(t, tc.allow)
				require.Empty(t, r.Header.Get("Authorization"))
				ctx, ok := security.FromContext(r.Context())
				require.True(t, ok)
				require.IsType(t, &robotctx.SecurityContext{}, ctx)
				require.Equal(t, active.Name, ctx.GetUsername())
				require.True(t, ctx.IsAuthenticated())
				require.False(t, ctx.IsSysAdmin())
				w.WriteHeader(http.StatusNoContent)
			})
			require.True(t, handleWorkload(w, req, next, testVerifier{projectID: 3}, robots))
			if tc.allow {
				require.Equal(t, http.StatusNoContent, w.Code)
			} else {
				require.Equal(t, http.StatusUnauthorized, w.Code)
			}
		})
	}
}

func TestWorkloadSystemRobot(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*robotctl.Robot)
	}{
		{"active", nil},
		{"project instead", func(r *robotctl.Robot) { r.Level = robotctl.LEVELPROJECT; r.ProjectID = 3 }},
		{"project reference", func(r *robotctl.Robot) { r.ProjectID = 3 }},
		{"different ID", func(r *robotctl.Robot) { r.ID++ }},
		{"changed prefix", func(r *robotctl.Robot) { r.Name = "bot$global-ci" }},
		{"hidden", func(r *robotctl.Robot) { r.Visible = false }},
		{"legacy", func(r *robotctl.Robot) { r.Editable = false }},
		{"disabled", func(r *robotctl.Robot) { r.Disabled = true }},
		{"expired", func(r *robotctl.Robot) { r.ExpiresAt = time.Now().Unix() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			robot := &robotctl.Robot{
				Robot: model.Robot{ID: 7, Name: "robot$global-ci", ExpiresAt: -1, Visible: true},
				Level: robotctl.LEVELSYSTEM, Editable: true,
			}
			if tc.edit != nil {
				tc.edit(robot)
			}
			robots := mockrobot.NewController(t)
			robots.On("Get", mock.Anything, int64(7), &robotctl.Option{WithPermission: true}).Return(robot, nil).Once()
			req := httptest.NewRequest("GET", tokenURL, nil)
			req.SetBasicAuth("wi-ci", "valid-jwt")
			w := httptest.NewRecorder()
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.True(t, workloadidentity.SystemExchange(r.Context()))
				require.Empty(t, r.Header.Get("Authorization"))
				sc, ok := security.FromContext(r.Context())
				require.True(t, ok)
				require.Equal(t, robot.Name, sc.GetUsername())
				require.False(t, sc.IsSysAdmin())
				require.False(t, sc.IsSolutionUser())
				w.WriteHeader(http.StatusNoContent)
			})
			require.True(t, handleWorkload(w, req, next, testVerifier{system: true}, robots))
			if tc.edit == nil {
				require.Equal(t, http.StatusNoContent, w.Code)
			} else {
				require.Equal(t, http.StatusUnauthorized, w.Code)
			}
		})
	}
}

type apiVerifier struct {
	testVerifier
	expires time.Time
}

func (apiVerifier) APIEnabled() bool { return true }

func (v apiVerifier) VerifyAPI(ctx context.Context, username, raw string) (workloadidentity.Target, workloadidentity.APIResult) {
	if username == "" {
		username = "wi-ci"
	}
	target, ok := v.Verify(ctx, username, raw)
	if !ok {
		return workloadidentity.Target{}, workloadidentity.APIDenied
	}
	target.Expiry = v.expires
	return target, workloadidentity.APIAuthenticated
}

func TestWorkloadAPIRoutes(t *testing.T) {
	const resource = "/api/v2.0/projects/demo/repositories/app"
	for _, tc := range []struct {
		name, method, path                         string
		basic, duplicate, expired, dispatch, allow bool
	}{
		{name: "system API write", method: "PUT", path: resource, dispatch: true, allow: true},
		{name: "Basic API read", basic: true, method: "GET", path: resource, dispatch: true, allow: true},
		{name: "expired before authorization", method: "GET", path: resource, expired: true, dispatch: true},
		{name: "mixed credentials", method: "GET", path: resource, duplicate: true},
		{name: "unsupported Basic endpoint", method: "POST", path: "/api/internal/configurations", basic: true},
		{name: "unsupported version", method: "POST", path: "/api/v2.01/projects"},
		{name: "extension admin API", method: "GET", path: "/api/cp/v1/features"},
		{name: "no Bearer token exchange", method: "GET", path: tokenURL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verify := apiVerifier{testVerifier{system: true}, time.Now().Add(time.Minute)}
			if tc.expired {
				verify.expires = time.Now().Add(-time.Second)
			}
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.basic {
				req.SetBasicAuth("wi-ci", "valid-jwt")
			} else {
				req.Header.Set("Authorization", "bearer valid-jwt")
			}
			if tc.duplicate {
				req.Header.Add("Authorization", "Bearer another-token")
			}
			robots := mockrobot.NewController(t)
			if tc.dispatch {
				r := &robotctl.Robot{
					Robot: model.Robot{ID: 7, Name: "robot$global-ci", ExpiresAt: -1, Visible: true},
					Level: robotctl.LEVELSYSTEM, Editable: true,
				}
				robots.On("Get", mock.Anything, int64(7), &robotctl.Option{WithPermission: true}).Return(r, nil).Once()
			}
			w := httptest.NewRecorder()
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				require.True(t, tc.allow)
				require.Empty(t, r.Header.Get("Authorization"))
				require.False(t, workloadidentity.SystemExchange(r.Context()))
				sc, ok := security.FromContext(r.Context())
				require.True(t, ok)
				require.Equal(t, "robot", sc.Name())
				require.False(t, sc.IsSysAdmin())
				require.False(t, sc.IsSolutionUser())
				w.WriteHeader(http.StatusNoContent)
			})
			require.True(t, handleWorkload(w, req, next, verify, robots))
			require.Empty(t, req.Header.Get("Authorization"))
			require.NotContains(t, w.Body.String(), "valid-jwt")
			if tc.allow {
				require.Equal(t, http.StatusNoContent, w.Code)
			} else {
				require.Equal(t, http.StatusUnauthorized, w.Code)
			}
		})
	}
}
