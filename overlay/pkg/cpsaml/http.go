// SPDX-License-Identifier: Apache-2.0

package cpsaml

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/xml"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/crewjam/saml"
	"github.com/goharbor/harbor/src/lib/orm"
)

const cookieName = "__Host-cp-saml"

func token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func validToken(raw string) bool {
	if len(raw) != 43 {
		return false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	return err == nil && len(b) == 32
}

// Middleware terminates only these four fixed routes. Only the IdP POST
// binding accepts a cross-origin write. It must have the independent
// one-use browser cookie and relay secret, and never reaches Beego routes.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method := http.MethodGet
		switch r.URL.Path {
		case acsPath:
			method = http.MethodPost
		case loginPath, metadataPath, statusPath:
		default:
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if r.Method != method {
			w.Header().Set("Allow", method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.RawQuery != "" || r.URL.RawPath != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if stateDB == nil {
			if r.URL.Path == statusPath {
				status(w, false)
			} else {
				http.NotFound(w, r)
			}
			return
		}
		r = r.WithContext(orm.Clone(r.Context()))
		p, err := active(r.Context(), r.Host)
		if r.URL.Path == statusPath {
			status(w, err == nil)
			return
		}
		if err == nil {
			switch r.URL.Path {
			case loginPath:
				err = p.login(w, r)
			case metadataPath:
				err = p.metadata(w)
			case acsPath:
				err = p.receive(w, r)
			}
		}
		if err != nil {
			http.Error(w, "SAML login unavailable or denied. Return to Harbor and sign in again.", http.StatusForbidden)
		}
	})
}

func status(w http.ResponseWriter, enabled bool) {
	w.Header().Set("Content-Type", "application/json")
	if enabled {
		io.WriteString(w, `{"enabled":true}`)
	} else {
		io.WriteString(w, `{"enabled":false}`)
	}
}

func (p *provider) metadata(w http.ResponseWriter) error {
	b, err := xml.Marshal(p.sp.Metadata())
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Write(b)
	return nil
}

func correlationCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteNoneMode, MaxAge: age}
}

func (p *provider) login(w http.ResponseWriter, r *http.Request) error {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return errInvalid
	}
	req, err := p.sp.MakeAuthenticationRequest(p.SSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return err
	}
	relay, secret := token(), token()
	dest, err := req.Redirect(relay, &p.sp)
	if err != nil {
		return err
	}
	if err := remember(r.Context(), secret+"."+relay, p.fingerprint+":"+req.ID); err != nil {
		return err
	}
	http.SetCookie(w, correlationCookie(secret, 300))
	http.Redirect(w, r, dest.String(), http.StatusFound)
	return nil
}

func submission(w http.ResponseWriter, r *http.Request) (string, []byte, error) {
	cookies := r.CookiesNamed(cookieName)
	if len(cookies) != 1 || !validToken(cookies[0].Value) {
		return "", nil, errInvalid
	}
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/x-www-form-urlencoded" {
		return "", nil, errInvalid
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512<<10))
	if err != nil {
		return "", nil, errInvalid
	}
	form, err := url.ParseQuery(string(b))
	if err != nil || len(form) != 2 || len(form["RelayState"]) != 1 || !validToken(form.Get("RelayState")) || len(form["SAMLResponse"]) != 1 {
		return "", nil, errInvalid
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(form.Get("SAMLResponse"))
	if err != nil || len(raw) == 0 || len(raw) > 256<<10 {
		return "", nil, errInvalid
	}
	return cookies[0].Value + "." + form.Get("RelayState"), raw, nil
}

func (p *provider) receive(w http.ResponseWriter, r *http.Request) error {
	key, raw, err := submission(w, r)
	if err != nil {
		return err
	}
	reference, err := consume(r.Context(), key)
	if err != nil {
		return err
	}
	http.SetCookie(w, correlationCookie("", -1))
	policy, id, ok := strings.Cut(reference, ":")
	if !ok || policy != p.fingerprint {
		return errInvalid
	}
	g, err := p.verify(raw, id)
	if err != nil {
		return err
	}
	if err := p.createSession(w, r, g); err != nil {
		return err
	}
	http.Redirect(w, r, "/harbor/projects", http.StatusSeeOther)
	return nil
}
