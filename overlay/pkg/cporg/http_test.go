// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goharbor/harbor/src/common/models"
	"github.com/goharbor/harbor/src/common/security"
)

type testUser struct {
	security.Context
	user     models.User
	kind     string
	solution bool
}

func (u testUser) Name() string          { return u.kind }
func (u testUser) IsAuthenticated() bool { return true }
func (u testUser) IsSysAdmin() bool      { return u.user.SysAdminFlag || u.user.AdminRoleInAuth }
func (u testUser) IsSolutionUser() bool  { return u.solution }
func (u testUser) User() *models.User    { return &u.user }
func (u testUser) GetUsername() string   { return u.user.Username }

func TestPrincipal(t *testing.T) {
	if _, ok := principal(t.Context()); ok {
		t.Fatal("anonymous actor")
	}
	u := testUser{user: models.User{UserID: 3, Username: "alice", AdminRoleInAuth: true}, kind: "local"}
	a, ok := principal(security.NewContext(t.Context(), u))
	if !ok || a.UserID != 3 || !a.ExternalAdmin || !a.SystemAdmin {
		t.Fatal(a)
	}
	for _, mutate := range []func(*testUser){
		func(s *testUser) { s.kind = "robot" },
		func(s *testUser) { s.kind = "v2token" },
		func(s *testUser) { s.solution = true },
		func(s *testUser) { s.user.Deleted = true },
		func(s *testUser) { s.user.UserID = 0 },
	} {
		bad := u
		mutate(&bad)
		if _, ok := principal(security.NewContext(t.Context(), bad)); ok {
			t.Fatal("accepted ineligible actor")
		}
	}
}

func TestStrictDecode(t *testing.T) {
	const body = `{"action":"save","organization":{"name":"north","revision":"0","budget_gib":1,"projects":[],"members":[]}}`
	for _, test := range []struct {
		body, kind string
		status     int
	}{
		{body, "application/json; charset=utf-8", 200},
		{body, "text/plain", 415},
		{body + "{}", "application/json", 400},
		{strings.Replace(body, `"action"`, `"Action"`, 1), "application/json", 400},
		{strings.Replace(body, `"name"`, `"name":"east","name"`, 1), "application/json", 400},
		{strings.Replace(body, `"projects":[]`, `"projects":null`, 1), "application/json", 400},
		{strings.Replace(body, `"members"`, `"owner":true,"members"`, 1), "application/json", 400},
		{strings.Repeat(" ", 512<<10) + body, "application/json", 413},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(test.body))
		r.Header.Set("Content-Type", test.kind)
		got := decode(w, r)
		if (got != nil) != (test.status == 200) || w.Code != test.status {
			t.Fatalf("status %d, expected %d", w.Code, test.status)
		}
		if got == nil && w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatal("cacheable denial")
		}
	}
}

func TestDisabled(t *testing.T) {
	t.Setenv("HARBOR_ORGANIZATIONS", "false")
	if err := Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	ServeHTTP(w, httptest.NewRequest("GET", Path, nil))
	if w.Code != 404 {
		t.Error(w.Code)
	}
	t.Setenv("HARBOR_ORGANIZATIONS", "on")
	if Initialize(t.Context()) == nil {
		t.Fatal("unexpected flag accepted")
	}
}
