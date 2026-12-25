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
)

func defaults() snapshot {
	return snapshot{Revision: "3", settings: settings{Flags: make(map[string]bool), Jobs: make(map[string]runs)}}
}

func TestRequestShapes(t *testing.T) {
	for _, data := range []string{
		`{"revision":"1","action":"toggle","key":"exchange","enabled":true,"enabled":false}`,
		`{"revision":"1","action":"toggle","key":"links","enabled":true,"extra":0}`,
		`{"action":"links","links":{"projects":{}}}`,
		`{"revision":"1","action":"links","links":{"projects":{}},"enabled":false}`,
		`{"revision":"1","action":"toggle","key":"exchange","enabled":null}`,
		`{"revision":"1","action":"run","profile":"a","schedule":"0 0 4 * * *"}`,
		`{"revision":"1","action":"schedule","profile":"a","schedule":"*/1 * * * * *"}`,
		`{"revision":"1","action":"schedule","profile":"a","schedule":"0 0 4 31 2 *"}`,
		`{"revision":"1","action":"stop","profile":"a","key":"packages"}`,
		`{"revision":"1","action":"stop","profile":"a","scheduleID":"aaaaaaaaaaaaaaaaaaaaaaaa"}`,
		`{"revision":"1","action":"repair","profile":"a"}`,
		`{"revision":"1","action":"repair","profile":"a","scheduleID":"aaaaaaaaaaaaaaaaaaaaaaaa@10"}`,
		`{"revision":"1","action":"repair","profile":"a","scheduleID":"aaaaaaaaaaaaaaaaaaaaaaaa","schedule":"0 0 1 * * *"}`,
		`{"revision":"1","action":"bindings","profile":"a","bindings":{}}`,
	} {
		var c change
		if strictJSON([]byte(data), &c) == nil && c.validShape() {
			t.Errorf("accepted %s", data)
		}
	}
	c := change{Revision: "1", Action: "schedule", Profile: "daily", Schedule: "0 0 4 * * *", Fingerprint: strings.Repeat("b", 64)}
	if !c.validShape() {
		t.Fatal("rejected daily transfer")
	}
	for _, action := range []string{"schedule", "run"} {
		c.Action = action
		if action == "run" {
			c.Schedule = ""
		}
		for _, bad := range []string{"", "bad", strings.Repeat("a", 63), strings.Repeat("A", 64)} {
			c.Fingerprint = bad
			if c.validShape() {
				t.Error("accepted invalid profile fingerprint for", action)
			}
		}
	}
	c.Fingerprint = strings.Repeat("b", 64)
	for _, action := range []string{"stop", "cancel", "resetRoutes"} {
		c.Action = action
		if action == "resetRoutes" {
			c.Profile = ""
		}
		if c.validShape() {
			t.Error("accepted unused profile fingerprint for", action)
		}
	}
}

func TestRepairRetainsStoredHandleOnOutage(t *testing.T) {
	s := defaults()
	before := runs{Periodic: strings.Repeat("c", 24), Cron: "0 0 1 * * *", Manual: "manual"}
	s.Jobs["backup"] = before
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	t.Setenv("HARBOR_TRANSFER_CONFIG", "profile.json")
	t.Setenv("JOBSERVICE_URL", srv.URL)
	t.Setenv("CORE_SECRET", "fixture")
	c := change{Revision: "3", Profile: "backup", Action: "repair", ScheduleID: strings.Repeat("d", 24)}
	r := &repository{}
	if _, err := r.apply(t.Context(), &s, c); err != conflict {
		t.Fatal("expected conflict on stale ID", err)
	}
	c.ScheduleID = before.Periodic
	if _, err := r.apply(t.Context(), &s, c); err != unavailable {
		t.Fatal("expected unavailable on inventory 404", err)
	}
	if s.Jobs["backup"] != before {
		t.Fatal("lost transfer records")
	}
}

func TestPortalAndLinkChanges(t *testing.T) {
	for _, bad := range []string{`{"links":true}`, `{"bookmarks":null}`, `{"branding":true,"branding":true}`, `null`} {
		if _, err := portalDefaults(bad); err == nil {
			t.Error("accepted", bad)
		}
	}
	d, err := portalDefaults(`{"branding":true}`)
	if err != nil {
		t.Fatal(err)
	}
	r := &repository{defaults: d}
	s := defaults()
	yes := true
	ctx := t.Context()
	if _, err = r.apply(ctx, &s, change{Revision: "3", Action: "toggle", Key: "bookmarks", Enabled: &yes}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"unknown", "policy", "audit", "iam", "immutability", "pgx", "links"} {
		if _, err = r.apply(ctx, &s, change{Revision: "3", Action: "toggle", Key: key, Enabled: &yes}); err != invalid {
			t.Error("accepted", key)
		}
	}
	for _, raw := range []string{`{"projects":{"a":["b"],"b":["a"]}}`, `{}`, `null`, `{"projects":{"a":["A"]}}`} {
		if _, err = r.apply(ctx, &s, change{Revision: "3", Action: "links", Links: json.RawMessage(raw)}); err != invalid {
			t.Errorf("accepted %s", raw)
		}
	}
	for _, raw := range []string{`{"projects":{"a":["b"],"b":["c"]}}`, emptyLinks} {
		if _, err = r.apply(ctx, &s, change{Revision: "3", Action: "links", Links: json.RawMessage(raw)}); err != nil {
			t.Fatal(err)
		}
		if s.Flags["links"] != (raw != emptyLinks) {
			t.Fatal("wrong links toggle")
		}
		if _, err := encodeSettings(ctx, s.settings); err != nil {
			t.Fatal(err)
		}
	}
	bad := s.settings
	bad.Links = json.RawMessage(`{"projects":{"a":["a"]}}`)
	if _, err := encodeSettings(ctx, bad); err == nil {
		t.Fatal("stored invalid graph")
	}
	if got := r.portal(s); !reflect.DeepEqual(got, map[string]bool{"branding": true, "workloadIdentity": false, "bookmarks": true}) {
		t.Fatal(got)
	}
}

func TestAccessBoundaries(t *testing.T) {
	old := active
	defer func() { active = old }()
	active = nil
	req := httptest.NewRequest(http.MethodGet, FeaturesPath, nil)
	w := httptest.NewRecorder()
	ServeHTTP(w, req)
	if w.Code != 404 || !PackagesAllowed(context.Background()) {
		t.Fatal("disabled management changed defaults")
	}
	active = &repository{}
	s := defaults()
	s.Flags["packages"] = false
	s.Jobs["private"] = runs{Manual: "internal"}
	ctx := context.WithValue(t.Context(), contextKey{}, s)
	if PackagesAllowed(context.Background()) || PackagesAllowed(ctx) {
		t.Fatal("package control failed open")
	}
	w = httptest.NewRecorder()
	ServeHTTP(w, req.WithContext(ctx))
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	req = httptest.NewRequest(http.MethodGet, PortalPath, nil)
	w = httptest.NewRecorder()
	ServeHTTP(w, req.WithContext(ctx))
	if w.Code != 200 || strings.Contains(w.Body.String(), "private") || strings.Contains(w.Body.String(), "internal") {
		t.Fatal(w.Body)
	}
	var document map[string]bool
	if err := json.Unmarshal(w.Body.Bytes(), &document); err != nil || len(document) != 3 {
		t.Fatal("expected only portal flags")
	}
	req = httptest.NewRequest(http.MethodPost, PortalPath, nil)
	w = httptest.NewRecorder()
	ServeHTTP(w, req.WithContext(ctx))
	if w.Code != 405 {
		t.Fatal(w.Code)
	}
}

func TestUnconfiguredProfiles(t *testing.T) {
	t.Setenv("HARBOR_TRANSFER_CONFIG", "")
	r := &repository{}
	s := defaults()
	report, err := r.overview(t.Context(), s, true)
	if err != nil || report.Profiles == nil || len(report.Profiles) > 0 || report.Revision != "3" {
		t.Fatal(report, err)
	}
	for _, op := range []string{"run", "stop", "cancel"} {
		if _, err := r.apply(t.Context(), &s, change{Action: op, Revision: "3", Profile: "missing"}); err != invalid {
			t.Fatal("unknown transfer", op, err)
		}
	}
}
