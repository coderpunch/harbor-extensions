// SPDX-License-Identifier: Apache-2.0

package cpreports

import (
	"bytes"
	"encoding/csv"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goharbor/harbor/src/common/security"
)

type principal struct {
	security.Context
	kind                           string
	authenticated, admin, solution bool
}

func (p principal) Name() string          { return p.kind }
func (p principal) IsAuthenticated() bool { return p.authenticated }
func (p principal) IsSysAdmin() bool      { return p.admin }
func (p principal) IsSolutionUser() bool  { return p.solution }

var admin = principal{kind: "local", authenticated: true, admin: true}

func request(method, path string, user security.Context) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	r := httptest.NewRequest(method, path, nil)
	if user != nil {
		r = r.WithContext(security.NewContext(r.Context(), user))
	}
	ServeHTTP(w, r)
	return w
}

func TestGuard(t *testing.T) {
	old := current
	t.Cleanup(func() { current = old })
	current = nil
	for _, val := range []string{"", "false", "TRUE"} {
		t.Setenv("HARBOR_SECURITY_REPORTS", val)
		if err := Initialize(t.Context()); (err != nil) != (val == "TRUE") {
			t.Fatalf("unexpected flag handling %q: %v", val, err)
		}
		if request("GET", Path, admin).Code != 404 {
			t.Fatal("reports enabled without opt-in")
		}
	}
	t.Setenv("HARBOR_SECURITY_REPORTS", "true")
	for _, age := range []string{"0", "-1", "8761", "1w"} {
		t.Setenv("HARBOR_REPORT_MAX_AGE_HOURS", age)
		if err := Initialize(t.Context()); err == nil || !strings.Contains(err.Error(), "MAX_AGE") {
			t.Fatalf("invalid age %q: %v", age, err)
		}
	}
	current = &service{slots: make(chan struct{}, 1)}
	current.slots <- struct{}{}
	for _, u := range []security.Context{
		nil, principal{kind: "local", admin: true}, principal{kind: "local", authenticated: true},
		principal{kind: "robot", authenticated: true, admin: true},
		principal{kind: "local", authenticated: true, admin: true, solution: true},
		principal{kind: "secret", authenticated: true, admin: true},
	} {
		for _, path := range []string{Path, exportPath, assessmentPath} {
			w := request("GET", path, u)
			if w.Code != 403 || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatalf("unexpected access for %+v to %s: %d", u, path, w.Code)
			}
		}
	}
	for _, tt := range []struct {
		method, path string
		status       int
	}{
		{"GET", assessmentPath, 400}, {"POST", assessmentPath, 405}, {"GET", Path + "/unknown", 404}, {"POST", Path, 405}, {"HEAD", exportPath, 405},
		{"GET", Path + "?organization=abc", 400}, {"GET", Path + "?severity=other", 400},
		{"GET", exportPath + "?limit=1", 400}, {"GET", Path, 429},
	} {
		if w := request(tt.method, tt.path, admin); w.Code != tt.status {
			t.Fatalf("%s %s: %d, want %d", tt.method, tt.path, w.Code, tt.status)
		}
	}
}

func TestFilters(t *testing.T) {
	for _, raw := range []string{
		"project=1&project=2", "offset=-1", "offset=100001", "offset=1.2", "limit=0", "limit=201",
		"severity=HIGH", "project=+1", "project=2147483648", "organization=a%2Fb", "organization=Other",
		"organization=", "project=1%26limit=2", "kind=coverage", "project=1;project=2", "%zz", "debug=true",
		"project=0", "project=-2", "limit=10&%6cimit=10", strings.Repeat("x", 1025),
	} {
		if _, ok := parse(raw, false, true); ok {
			t.Errorf("accepted %q", raw)
		}
	}
	for _, raw := range []string{"kind=coverage&severity=high", "offset=0", "limit=1", "kind=wrong"} {
		if _, ok := parse(raw, true, true); ok {
			t.Errorf("accepted export %q", raw)
		}
	}
	if f, ok := parse("project=1&limit=200&offset=100000&severity=high&organization=org-2", false, true); !ok || f.project != 1 || f.limit != 200 || f.offset != 100000 || f.severity != "high" || f.organization != "org-2" {
		t.Errorf("valid filter rejected: %+v", f)
	}
	if _, ok := parse("organization=team", false, false); ok {
		t.Error("organization filter silently ignored")
	}
}

func TestCSV(t *testing.T) {
	var b bytes.Buffer
	risky := []string{"=1+1", "  @x", "\t-a", "\uFEFF +=ab", "\rtext", "\u200B＝1", "＠x", "\n3"}
	safe := []string{"1.2.3+build", "CVE-123", "comma, quote\" and\nnewline", ""}
	writeCSV(&b, append(risky, safe...))
	if !strings.HasPrefix(b.String(), "\"'=1+1\",") || !strings.HasSuffix(b.String(), ",\"\"\r\n") {
		t.Fatalf("format: %q", b.String())
	}
	rows, err := csv.NewReader(&b).ReadAll()
	if err != nil || len(rows) != 1 {
		t.Fatalf("CSV parsing: %v", err)
	}
	for i, v := range risky {
		if rows[0][i] != "'"+v {
			t.Errorf("unsafe: %q", rows[0][i])
		}
	}
	for i, v := range safe {
		if rows[0][i+len(risky)] != v {
			t.Errorf("corrupt: %q", v)
		}
	}
}

func TestAssessmentScope(t *testing.T) {
	const digest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const path = "project=41&repository=one%2Fapp&digest=" + digest
	sel, ok := parseSelection(path, false)
	if !ok || sel.ProjectID != 41 || sel.Repository != "one/app" || sel.Digest != digest {
		t.Fatal("invalid selection")
	}
	sel, ok = parseSelection(path+"&organization=team", true)
	if !ok || sel.Organization != "team" {
		t.Fatal("organization missing")
	}
	for _, raw := range []string{path + "&organization=team", path + "&project=41", path + "&severity=high",
		"repository=one/app&digest=" + digest, "project=41&digest=" + digest, "project=41&repository=one/app&digest=latest",
		"project=41&repository=one/app&digest=", path + "%zz"} {
		if _, ok := parseSelection(raw, false); ok {
			t.Fatalf("accepted invalid scope %q", raw)
		}
	}
}
