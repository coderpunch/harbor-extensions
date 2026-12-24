// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/lib/config"
	_ "github.com/goharbor/harbor/src/pkg/config/inmemory"
	"github.com/goharbor/harbor/src/pkg/cppackages"
)

func TestThemeBoundary(t *testing.T) {
	for _, bad := range []string{
		`null`, `[]`, `{"name":true}`, `{"name":null}`, `{"name":"test","name":"test"}`,
		`{"Name":"test"}`, `{"credentials":""}`, `{"name":" test"}`, `{"loginTitle":"test\nword"}`,
		`{"name":"` + strings.Repeat("本", 81) + `"}`, `{"loginTitle":"` + strings.Repeat("t", 161) + `"}`,
		`{"introduction":"` + strings.Repeat("t", 513) + `"}`,
		`{"logoLight":"https://example.com/logo.png"}`, `{"logoDark":"//example.com/logo.png"}`,
		`{"faviconLight":"/api/admin/logo.png"}`, `{"faviconDark":"/images/../secret.png"}`,
		`{"loginImage":"/images/x.png?access=123"}`, `{"loginImage":"/images/x.svg')"}`,
		`{"loginImage":"/images/%2e%2e/secret.png"}`, `{"loginImage":"data:image/png,aaaa"}`,
		`{"loginImage":"/images/` + strings.Repeat("x", 245) + `.jpg"}`,
		`{"loginBackground":"url(https://example.com)"}`, `{"headerLight":"#fff"}`, `{"headerDark":"black"}`,
	} {
		var c change
		var cfg settings
		data := `{"action":"theme","revision":"3","theme":` + bad + `}`
		if strictJSON([]byte(data), &c) == nil {
			t.Errorf("accepted public branding input %s", bad)
		}
		if strictJSON([]byte(`{"theme":`+bad+`}`), &cfg) == nil {
			t.Errorf("accepted stored branding input %s", bad)
		}
	}
}

func TestThemeRoundTrip(t *testing.T) {
	r, s := &repository{}, defaults()
	s.Flags["exchange"] = true
	s.Jobs["private"] = runs{Manual: "internal"}
	s.DisabledRoutes = map[string]bool{strings.Repeat("f", 64): true}
	raw := `{"action":"theme","revision":"3","theme":{
		"name":"` + strings.Repeat("本", 80) + `","loginTitle":"Sign in","introduction":"Use SSO",
		"headerLight":"#99ccFF","headerDark":"#445566","loginBackground":"#000000",
		"logoLight":"/images/brand/site_logo-v1.svg","logoDark":"/images/dark.logo.png",
		"loginImage":"/images/forge-cover.webp","faviconLight":"/images/site.ico","faviconDark":""
	}}`
	var c change
	if strictJSON([]byte(raw), &c) != nil {
		t.Fatal("valid theme failed validation")
	}
	if _, err := r.apply(t.Context(), &s, c); err != nil || !s.Flags["branding"] || len(s.Theme) != 10 {
		t.Fatal(s, err)
	}
	b, err := encodeSettings(t.Context(), s.settings)
	var restored settings
	if err != nil || strictJSON(b, &restored) != nil || !reflect.DeepEqual(restored.Theme, c.Theme) {
		t.Fatal("theme lost during save", err)
	}
	pub := r.publicPreferences(s)
	if len(pub) != 4 || !reflect.DeepEqual(pub["theme"], c.Theme) || pub["branding"] != true {
		t.Fatal("unexpected public data", pub)
	}
	s.Flags["branding"] = false
	if len(r.publicPreferences(s)) != 3 || len(s.Theme) == 0 {
		t.Fatal("branding toggle must hide, but retain, overrides")
	}
	c.Theme = theme{}
	if _, err := r.apply(t.Context(), &s, c); err != nil || s.Flags["branding"] || len(s.Theme) != 0 {
		t.Fatal("reset must clear overrides and leave the flag alone", err)
	}
	b, err = encodeSettings(t.Context(), s.settings)
	if err != nil || strings.Contains(string(b), "theme") {
		t.Fatal("empty override persisted", err)
	}
}

func TestRouteSettings(t *testing.T) {
	s := defaults()
	proxy := strings.Repeat("a", 64)
	local := strings.Repeat("b", 64)
	routes := []cppackages.Route{
		{Key: proxy, Project: "private", Format: "npm", RefreshSeconds: 300},
		{Key: local, Project: "other", Format: "go"},
	}
	off := false
	s.Flags["packages"] = false
	c := change{Action: "route", Revision: "3", Key: proxy, Enabled: &off}
	if !c.validShape() || s.setRoute(routes, c) != nil || c.routeTarget(routes) != "npm/private" {
		t.Fatal("cannot pause mounted route")
	}
	seconds := 60
	refresh := change{Action: "refresh", Revision: "3", Key: proxy, RefreshSeconds: &seconds}
	if !refresh.validShape() || s.setRoute(routes, refresh) != nil || refresh.routeTarget(routes) != "npm/private=60s" {
		t.Fatal("cannot override mounted cache")
	}
	if got := s.routes(routes); len(got) != 2 || !got[0].Enabled || got[1].Enabled ||
		got[1].RefreshSeconds != 60 || got[1].DefaultRefreshSeconds != 300 {
		t.Fatal(got)
	}
	if _, err := encodeSettings(t.Context(), s.settings); err != nil {
		t.Fatal(err)
	}
	refresh.Key = local
	if s.setRoute(routes, refresh) != invalid {
		t.Fatal("accepted cache override for uncached route")
	}
	c.Key = strings.Repeat("c", 64)
	if s.setRoute(routes, c) != invalid {
		t.Fatal("accepted unapproved route")
	}
	c.Key, refresh.Key = proxy, proxy
	*c.Enabled = true
	seconds = 0
	if s.setRoute(routes, c) != nil || s.setRoute(routes, refresh) != nil ||
		len(s.DisabledRoutes) != 0 || len(s.RefreshSeconds) != 0 || s.Flags["packages"] {
		t.Fatal("reset changed global pause or left a stale override")
	}
	if got := s.routes(routes); got[1].RefreshSeconds != 300 || !got[1].Enabled {
		t.Fatal("mounted defaults did not resume", got)
	}
	for _, value := range []int{-1, 1, 59, 86401} {
		seconds = value
		if refresh.validShape() {
			t.Error("accepted cache refresh", seconds)
		}
		s.RefreshSeconds[proxy] = value
		if _, err := encodeSettings(t.Context(), s.settings); err == nil {
			t.Error("persisted cache refresh", seconds)
		}
	}
}

func TestRouteRollback(t *testing.T) {
	s := defaults()
	s.Flags["packages"] = false
	key := strings.Repeat("f", 64)
	s.DisabledRoutes = map[string]bool{key: true}
	s.RefreshSeconds = map[string]int{key: 600, strings.Repeat("0", 64): 90}
	if s.routeOverrides() != 2 {
		t.Fatal("did not count unique route overrides")
	}
	repo := &repository{}
	_, err := repo.apply(t.Context(), &s, change{Revision: "3", Action: "resetRoutes"})
	if err != nil || s.routeOverrides() != 0 || s.Flags["packages"] {
		t.Fatal("reset must also clear retired routes without unpausing packages", err)
	}
	data, err := encodeSettings(t.Context(), s.settings)
	if err != nil || strings.Contains(string(data), "disabledRoutes") || strings.Contains(string(data), "refreshSeconds") {
		t.Fatal("reset left incompatible fields", err)
	}
}

func TestRejectMixedActions(t *testing.T) {
	key := strings.Repeat("a", 64)
	for _, raw := range []string{
		`{"action":"resetRoutes","enabled":true}`,
		`{"action":"resetRoutes","theme":{}}`,
		`{"action":"theme"}`, `{"action":"theme","theme":{},"links":{}}`,
		`{"action":"run","profile":"demo","theme":{}}`,
		`{"action":"toggle","key":"links","enabled":true,"theme":{}}`,
		`{"action":"route","key":"npm","enabled":false}`,
		`{"action":"route","key":"` + key + `","enabled":true,"refreshSeconds":300}`,
		`{"action":"refresh","key":"` + key + `","refreshSeconds":null}`,
		`{"action":"refresh","key":"` + key + `","enabled":true,"refreshSeconds":300}`,
	} {
		c := change{Revision: "3"}
		if strictJSON([]byte(raw), &c) == nil && c.validShape() {
			t.Error("accepted", raw)
		}
	}
}

type adminUser struct {
	security.Context
	admin, solution bool
}

func (u adminUser) IsAuthenticated() bool { return true }
func (u adminUser) IsSysAdmin() bool      { return u.admin }
func (u adminUser) IsSolutionUser() bool  { return u.solution }

func TestAdminWriteGuards(t *testing.T) {
	old := active
	t.Cleanup(func() { active = old })
	active = &repository{}
	config.InitWithSettings(map[string]any{common.ReadOnly: true})
	t.Cleanup(func() { config.InitWithSettings(map[string]any{common.ReadOnly: false}) })
	s := defaults()
	s.Theme = theme{"name": "Demo"}
	s.Flags["branding"] = true
	ctx := context.WithValue(t.Context(), contextKey{}, s)
	for _, user := range []adminUser{{}, {admin: true, solution: true}, {admin: true}} {
		r := httptest.NewRequest(http.MethodPost, FeaturesPath, strings.NewReader(`{"action":"theme","revision":"3","theme":{}}`))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ServeHTTP(w, r.WithContext(security.NewContext(ctx, user)))
		if w.Code != 403 {
			t.Fatalf("unprivileged or read-only mutation allowed, %v", w.Code)
		}
	}
	w := httptest.NewRecorder()
	ServeHTTP(w, httptest.NewRequest(http.MethodGet, PortalPath, nil).WithContext(ctx))
	var doc map[string]any
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &doc) != nil || len(doc) != 4 || doc["theme"] == nil {
		t.Fatal("missing safe preferences", w.Body)
	}
}
