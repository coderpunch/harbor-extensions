// SPDX-License-Identifier: Apache-2.0

package cpsaml

import (
	"encoding/base64"
	"encoding/json/v2"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/goharbor/harbor/src/common/models"
)

func TestStatusAndIsolation(t *testing.T) {
	t.Setenv(configEnv, "")
	if err := Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for _, c := range []struct {
		path, method string
		status       int
	}{
		{statusPath, "GET", 200}, {loginPath, "GET", 404}, {metadataPath, "GET", 404}, {acsPath, "POST", 404},
		{acsPath, "GET", 405}, {loginPath, "POST", 405}, {loginPath + "?url=unexpected", "GET", 400},
		{"/c/login", "POST", 204}, {"/c/log_out", "GET", 204}, {"/c/saml/acs/", "POST", 204},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(c.method, "https://harbor.example.org"+c.path, nil))
		if w.Code != c.status {
			t.Fatalf("%s %s returned %d", c.method, c.path, w.Code)
		}
		if c.path == statusPath && (w.Body.String() != `{"enabled":false}` || w.Header().Get("Cache-Control") != "no-store") {
			t.Fatal("disabled status")
		}
	}
}

func TestMetadataAndBrowser(t *testing.T) {
	p, _, _ := fixture(t)
	rec := httptest.NewRecorder()
	if p.metadata(rec) != nil {
		t.Fatal("metadata")
	}
	var m saml.EntityDescriptor
	if err := xml.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m.EntityID != p.Origin+metadataPath || len(m.SPSSODescriptors) != 1 {
		t.Fatal("descriptor")
	}
	d := m.SPSSODescriptors[0]
	if d.WantAssertionsSigned == nil || !*d.WantAssertionsSigned || len(d.SingleLogoutServices) != 0 ||
		len(d.AssertionConsumerServices) != 1 || d.AssertionConsumerServices[0].Binding != saml.HTTPPostBinding ||
		d.AssertionConsumerServices[0].Location != p.Origin+acsPath {
		t.Fatal("unexpected binding")
	}
	browser := httptest.NewRequest("GET", p.Origin+loginPath, nil)
	browser.Header.Set("Sec-Fetch-Site", "cross-site")
	out := httptest.NewRecorder()
	if p.login(out, browser) != errInvalid || out.Header().Get("Location") != "" {
		t.Fatal("unexpected cross-site initiation")
	}
	c := correlationCookie(token(), 300)
	if c.Name != cookieName || !c.HttpOnly || !c.Secure || c.Domain != "" || c.SameSite != http.SameSiteNoneMode || c.Path != "/" || c.MaxAge != 300 {
		t.Fatal("browser binding cookie")
	}
}

func TestPostBinding(t *testing.T) {
	secret, relay := token(), token()
	raw := base64.StdEncoding.EncodeToString([]byte("response"))
	form := url.Values{"SAMLResponse": {raw}, "RelayState": {relay}}.Encode()
	post := func(data string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "https://harbor.example.org"+acsPath, strings.NewReader(data))
		r.AddCookie(correlationCookie(secret, 300))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return r
	}
	key, value, err := submission(httptest.NewRecorder(), post(form))
	if err != nil || key != secret+"."+relay || string(value) != "response" {
		t.Fatal("valid submission")
	}
	missing := post(form)
	missing.Header.Del("Cookie")
	duplicate := post(form)
	duplicate.AddCookie(correlationCookie(token(), 300))
	wrong := post(form)
	wrong.Header.Set("Content-Type", "application/json")
	for _, r := range []*http.Request{
		missing, duplicate, wrong, post(form + "&RelayState=" + token()), post(form + "&SAMLResponse=other"),
		post(form + "&SAMLart=invalid"), post("RelayState=" + relay), post("RelayState=short&SAMLResponse=a"),
		post(form + strings.Repeat("x", 512<<10)),
	} {
		if _, _, err = submission(httptest.NewRecorder(), r); err == nil {
			t.Fatal("unexpected form acceptance")
		}
	}
}

func TestConfigurationAndPins(t *testing.T) {
	p, _, pin := fixture(t)
	path := filepath.Join(t.TempDir(), "settings.json")
	t.Setenv(configEnv, path)
	p.Certificate = path + ".pem"
	if err := os.WriteFile(p.Certificate, pin, 0600); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(p.settings)
	if err != nil {
		t.Fatal(err)
	}
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(string(encoded))
	initial, err := load()
	if err != nil {
		t.Fatal(err)
	}
	write(strings.Replace(string(encoded), "external-23", "external-42", 1))
	changed, err := load()
	if err != nil || changed.fingerprint == initial.fingerprint {
		t.Fatal("mapping change did not invalidate previous sessions")
	}
	for _, bad := range []string{
		string(encoded) + " {}", `{"unexpected":true,` + string(encoded[1:]), `{"issuer":"x",` + string(encoded[1:]),
		strings.Replace(string(encoded), `"subject"`, `"SUBJECT"`, 1),
		strings.Replace(string(encoded), "https://harbor", "http://harbor", 1),
		strings.Replace(string(encoded), p.SSOURL, "https://name@example.org/sso", 1),
		strings.Replace(string(encoded), p.SSOURL, p.SSOURL+"?relay=1", 1),
		strings.Replace(string(encoded), `"user_id":3`, `"user_id":1`, 1),
		strings.Repeat("x", (1<<20)+1),
	} {
		write(bad)
		if _, err := load(); err == nil {
			t.Fatal("accepted invalid mapping")
		}
	}
	if _, err := p.settings.build(append(pin, pin...), time.Now()); err == nil {
		t.Fatal("accepted extra certificate")
	}
	if _, err := p.settings.build(pin, time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("accepted expired signer")
	}
	if Initialize(t.Context()) == nil {
		t.Fatal("invalid configuration enabled")
	}
}

func TestAccountRestrictions(t *testing.T) {
	p, _, _ := fixture(t)
	m := p.Accounts[0]
	u := models.User{Username: m.Username, UserID: m.UserID}
	if !m.matches(&u) {
		t.Fatal("explicit mapping")
	}
	for _, change := range []func(*models.User){
		func(u *models.User) { u.UserID++ }, func(u *models.User) { u.Username += "2" },
		func(u *models.User) { u.SysAdminFlag = true }, func(u *models.User) { u.AdminRoleInAuth = true },
		func(u *models.User) { u.Deleted = true },
	} {
		changed := u
		change(&changed)
		if m.matches(&changed) {
			t.Fatal("accepted invalid mapping")
		}
	}
	s := p.settings
	s.Accounts = append(s.Accounts, m)
	if s.valid() {
		t.Fatal("duplicate identity")
	}
	s = p.settings
	s.Groups = append(s.Groups, s.Groups[0])
	if s.valid() {
		t.Fatal("duplicate group")
	}
	for _, g := range []grant{
		{UserID: m.UserID, Expires: time.Now().Unix() - 1, Policy: p.fingerprint},
		{UserID: m.UserID, Expires: time.Now().Unix() + 300, Policy: "old"},
		{UserID: 40, Expires: time.Now().Unix() + 300, Policy: p.fingerprint},
	} {
		if _, err := p.resolve(t.Context(), g); err == nil {
			t.Fatal("invalid session grant")
		}
	}
}
