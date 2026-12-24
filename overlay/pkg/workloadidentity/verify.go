// SPDX-License-Identifier: Apache-2.0

// Package workloadidentity exchanges an issuer-signed identity for a pinned
// project robot. Harbor still owns the robot and all authorization decisions.
package workloadidentity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	strict "sigs.k8s.io/json"
)

const Prefix = "wi-"

var usernamePattern = regexp.MustCompile("^" + Prefix + "[a-z0-9][a-z0-9._-]{0,62}$")

type binding struct {
	Username  string            `json:"username"`
	Issuer    string            `json:"issuer"`
	JWKS      string            `json:"jwks_url"`
	Subject   string            `json:"subject"`
	Audience  string            `json:"audience"`
	Claims    map[string]string `json:"claims"`
	RobotID   int64             `json:"robot_id"`
	RobotName string            `json:"robot_name"`
	verifier  *oidc.IDTokenVerifier
}

type Verifier struct{ bindings map[string]binding }
type Target struct {
	ID     int64
	Name   string
	Expiry time.Time
}

func Load(path string) (*Verifier, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return parse(f, http.DefaultClient)
}

func validURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil &&
		!u.ForceQuery && u.RawQuery == "" && u.Fragment == ""
}

func parse(r io.Reader, client *http.Client) (*Verifier, error) {
	const limit = 1 << 20
	var cfg struct {
		Bindings []binding `json:"bindings"`
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("cannot read bindings")
	}
	if problems, err := strict.UnmarshalStrict(data, &cfg); err != nil || len(problems) > 0 || len(cfg.Bindings) == 0 {
		return nil, errors.New("expected nonempty, strict JSON bindings")
	}
	v := &Verifier{bindings: make(map[string]binding)}
	keys := make(map[string]oidc.KeySet)
	for _, b := range cfg.Bindings {
		_, taken := v.bindings[b.Username]
		if taken || !usernamePattern.MatchString(b.Username) || !validURL(b.Issuer) || !validURL(b.JWKS) ||
			strings.TrimSpace(b.Subject) == "" || strings.TrimSpace(b.Audience) == "" ||
			b.RobotID <= 0 || strings.TrimSpace(b.RobotName) == "" {
			return nil, errors.New("invalid or duplicate binding")
		}
		for key, value := range b.Claims {
			if strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
				return nil, errors.New("empty claim constraint")
			}
		}
		if keys[b.JWKS] == nil {
			keys[b.JWKS] = newKeys(client, b.JWKS)
		}
		b.verifier = oidc.NewVerifier(b.Issuer, keys[b.JWKS], &oidc.Config{
			ClientID: b.Audience, SupportedSigningAlgs: []string{oidc.RS256},
		})
		v.bindings[b.Username] = b
	}
	return v, nil
}

// Verify never selects an issuer or key endpoint from untrusted token data.
// Avoid returning library errors, which can contain credentials or claims.
func (v *Verifier) Verify(ctx context.Context, username, rawJWT string) (Target, bool) {
	b, ok := v.bindings[username]
	if !ok || len(rawJWT) > 16384 || strings.Count(rawJWT, ".") != 2 {
		return Target{}, false
	}
	token, err := b.verifier.Verify(ctx, rawJWT)
	if err != nil || token.Issuer != b.Issuer || token.Subject != b.Subject ||
		len(token.Audience) != 1 || token.Audience[0] != b.Audience {
		return Target{}, false
	}
	now := time.Now()
	if token.IssuedAt.IsZero() || token.IssuedAt.After(now) || !token.Expiry.After(now) ||
		token.Expiry.Sub(token.IssuedAt) > time.Hour {
		return Target{}, false
	}

	var claims map[string]json.RawMessage
	if token.Claims(&claims) != nil {
		return Target{}, false
	}
	if raw, present := claims["nbf"]; present {
		var nbf int64
		if json.Unmarshal(raw, &nbf) != nil || nbf > now.Unix() {
			return Target{}, false
		}
	}
	for name, expected := range b.Claims {
		var value string
		if json.Unmarshal(claims[name], &value) != nil || value != expected {
			return Target{}, false
		}
	}
	return Target{ID: b.RobotID, Name: b.RobotName, Expiry: token.Expiry}, true
}
