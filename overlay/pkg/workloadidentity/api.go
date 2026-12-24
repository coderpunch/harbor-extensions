// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"

	strict "sigs.k8s.io/json"
)

type apiAudience struct{ issuer, audience string }
type apiPrincipal struct {
	apiAudience
	subject string
}

type APIResult int

const (
	APIDenied APIResult = iota
	APIAuthenticated
	APINativeOIDC
)

// APIEnabled is independent of the exchange pause. Reserved credentials
// must still be refused while the administrator pauses workload logins.
func (v *Verifier) APIEnabled() bool {
	return v != nil && len(v.apiTrust) > 0
}

// VerifyAPI verifies the named Basic binding, or selects exactly one
// enabled binding by issuer, audience, subject and claims for a Bearer JWT.
// APINativeOIDC means only Harbor's native OIDC verifier may authenticate
// the identity. Missing or bad credentials never fall back to a cookie.
func (v *Verifier) VerifyAPI(ctx context.Context, username, raw string) (Target, APIResult) {
	if !v.APIEnabled() || len(raw) > 16384 || strings.Count(raw, ".") != 2 {
		return Target{}, APIDenied
	}
	// Unverified data only selects a preconfigured candidate. Verify checks
	// the signature, algorithm, time window and all constraints again.
	payload := strings.SplitN(raw, ".", 3)[1]
	data, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Target{}, APIDenied
	}
	var claims map[string]json.RawMessage
	if issues, err := strict.UnmarshalStrict(data, &claims); err != nil || len(issues) > 0 {
		return Target{}, APIDenied
	}
	var issuer, subject string
	if json.Unmarshal(claims["iss"], &issuer) != nil || issuer == "" ||
		json.Unmarshal(claims["sub"], &subject) != nil || subject == "" {
		return Target{}, APIDenied
	}
	var one string
	var audiences []string
	if json.Unmarshal(claims["aud"], &one) == nil {
		audiences = []string{one}
	} else if json.Unmarshal(claims["aud"], &audiences) != nil {
		return Target{}, APIDenied
	}
	if len(audiences) == 0 {
		return Target{}, APIDenied
	}
	for _, audience := range audiences {
		if audience == "" {
			return Target{}, APIDenied
		}
		pair := apiAudience{issuer, audience}
		if _, reserved := v.apiTrust[pair]; !reserved {
			continue
		}
		if len(audiences) != 1 || ExchangeDisabled(ctx) {
			return Target{}, APIDenied
		}
		candidate := ""
		for _, b := range v.apiBindings[apiPrincipal{pair, subject}] {
			if b.Disabled || (username != "" && b.Username != username) || !b.matchesClaims(claims) {
				continue
			}
			if candidate != "" {
				return Target{}, APIDenied
			}
			candidate = b.Username
		}
		if candidate != "" {
			if target, ok := v.Verify(ctx, candidate, raw); ok {
				return target, APIAuthenticated
			}
		}
		return Target{}, APIDenied
	}
	if username == "" {
		return Target{}, APINativeOIDC
	}
	return Target{}, APIDenied
}
