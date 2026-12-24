// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// ProjectBinding is a deliberately restricted view. No public key material,
// discovery URLs or other projects' bindings are returned to a delegate.
type ProjectBinding struct {
	Username     string            `json:"username"`
	RobotID      int64             `json:"robot_id"`
	RobotName    string            `json:"robot_name"`
	Issuer       string            `json:"issuer"`
	Audience     string            `json:"audience"`
	IssuerClaims map[string]string `json:"issuer_claims"`
	ClaimPaths   bool              `json:"claim_paths"`
	APIAccess    bool              `json:"api_access"`
	Subject      string            `json:"subject"`
	Claims       map[string]string `json:"claims"`
	Disabled     bool              `json:"disabled"`
}

var invalidDelegation = errors.New("invalid project delegation or claim constraints")

func cleanText(s string, maxBytes int) bool {
	return s != "" && len(s) <= maxBytes && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) < 0
}

func validDelegatedRules(subject string, claims map[string]string) bool {
	if len(claims) > 32 || !cleanText(subject, 1024) {
		return false
	}
	for k, v := range claims {
		if !cleanText(k, 256) || !cleanText(v, 1024) {
			return false
		}
	}
	return true
}

func validateDelegations(base, v *Verifier) error {
	for _, b := range v.bindings {
		if b.DelegateProjectID == 0 {
			continue
		}
		if b.DelegateProjectID < 0 || b.Level == "system" || !b.FederatedOnly || !validDelegatedRules(b.Subject, b.Claims) {
			return invalidDelegation
		}
		// A change in project A must not make Bearer authentication for
		// project B ambiguous, even if the two tokens have different claims.
		if b.APIAccess && len(v.apiBindings[apiPrincipal{apiAudience{b.Issuer, b.Audience}, b.Subject}]) != 1 {
			return invalidDelegation
		}
		if base != nil {
			mounted, ok := base.bindings[b.Username]
			if !ok || mounted.DelegateProjectID != b.DelegateProjectID || mounted.RobotID != b.RobotID ||
				mounted.RobotName != b.RobotName || mounted.APIAccess != b.APIAccess || mounted.trust() != b.trust() {
				return invalidDelegation
			}
		}
	}
	return nil
}

func copyClaims(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	maps.Copy(dst, src)
	return dst
}

// ProjectBindings returns only the bindings eligible for a project. Callers
// must still check the live robot identity and all permissions for every row.
func (v *Verifier) ProjectBindings(projectID int64) []ProjectBinding {
	result := []ProjectBinding{}
	if v == nil || projectID <= 0 {
		return result
	}
	for _, b := range v.config.Bindings {
		if b.DelegateProjectID == projectID {
			result = append(result, ProjectBinding{
				Username: b.Username, RobotID: b.RobotID, RobotName: b.RobotName,
				Issuer: b.Issuer, Audience: b.Audience, IssuerClaims: copyClaims(b.IssuerClaims),
				ClaimPaths: b.ClaimPaths, APIAccess: b.APIAccess, Subject: b.Subject,
				Claims: copyClaims(b.Claims), Disabled: b.Disabled,
			})
		}
	}
	return result
}

// EditProjectBinding emits a complete replacement without mutating any
// cached policy. The caller must save it at exactly the originating revision
// through ValidateTransition, which checks the result against mounted trust.
func (v *Verifier) EditProjectBinding(projectID int64, username, subject string, claims map[string]string, disabled bool) (json.RawMessage, error) {
	if v == nil || projectID <= 0 || claims == nil || !validDelegatedRules(subject, claims) {
		return nil, invalidDelegation
	}
	cfg := v.config
	cfg.Bindings = slices.Clone(cfg.Bindings)
	for i := range cfg.Bindings {
		b := &cfg.Bindings[i]
		if b.Username == username && b.DelegateProjectID == projectID {
			b.Subject, b.Claims, b.Disabled = subject, copyClaims(claims), disabled
			return json.Marshal(cfg)
		}
	}
	return nil, invalidDelegation
}
