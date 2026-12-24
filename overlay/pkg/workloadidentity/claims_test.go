// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"encoding/json"
	"testing"
)

func TestClaimPathValidation(t *testing.T) {
	for _, test := range []struct {
		name  string
		value string
	}{
		{" ", "value"},
		{"name", "\t"},
		{"/groups/~", "value"},
		{"/groups/~2", "value"},
		{"/groups/~~0", "value"},
	} {
		rules := map[string]string{test.name: test.value}
		for _, b := range []binding{
			{ClaimPaths: true, Claims: rules},
			{ClaimPaths: true, IssuerClaims: rules},
		} {
			if b.validateClaims() == nil {
				t.Errorf("accepted invalid rule %q = %q", test.name, test.value)
			}
		}
	}
}

func TestClaimPathMissingOrMalformed(t *testing.T) {
	b := binding{ClaimPaths: true, Claims: map[string]string{"/groups/~3": "admin"}}
	if b.matchesClaims(map[string]json.RawMessage{"groups": json.RawMessage(`{"~3":"admin"}`)}) {
		t.Fatal("invalid escape was treated as a literal")
	}
	b.Claims = map[string]string{"/groups/id": "admin"}
	if b.matchesClaims(nil) {
		t.Fatal("missing root claim was accepted")
	}
}

func TestClaimPathCompatibility(t *testing.T) {
	claims := map[string]json.RawMessage{
		"/role/~":   json.RawMessage(`"literal"`),
		"role":      json.RawMessage(`{"~":"nested"}`),
		"role.name": json.RawMessage(`"flat"`),
		"teams":     json.RawMessage(`["main","ci"]`),
	}
	b := binding{Claims: map[string]string{"/role/~": "literal", "role.name": "flat"}}
	if err := b.validateClaims(); err != nil || !b.matchesClaims(claims) {
		t.Fatalf("legacy claim names changed: %v", err)
	}
	b.Claims["teams"] = "ci"
	if b.matchesClaims(claims) {
		t.Fatal("legacy binding accepted an array")
	}
	b.ClaimPaths = true
	delete(b.Claims, "/role/~")
	b.Claims["/~1role~1~0"] = "literal"
	b.Claims["/role/~0"] = "nested"
	if err := b.validateClaims(); err != nil || !b.matchesClaims(claims) {
		t.Fatalf("escaped and literal claims failed: %v", err)
	}
}

func TestInheritedClaimPaths(t *testing.T) {
	b := binding{
		ClaimPaths:   true,
		IssuerClaims: map[string]string{"/kubernetes.io/namespace": "build", "groups": "trusted"},
		Claims:       map[string]string{"/kubernetes.io/serviceaccount/name": "deployer", "groups": "publish"},
	}
	for _, tt := range []struct {
		name       string
		kubernetes string
		groups     string
		want       bool
	}{
		{"all rules", `{"namespace":"build","serviceaccount":{"name":"deployer"}}`, `["trusted","publish"]`, true},
		{"binding array leaf", `{"namespace":"build","serviceaccount":{"name":["other","deployer"]}}`, `["publish","trusted"]`, true},
		{"issuer mismatch", `{"namespace":"prod","serviceaccount":{"name":"deployer"}}`, `["trusted","publish"]`, false},
		{"binding mismatch", `{"namespace":"build","serviceaccount":{"name":"other"}}`, `["trusted","publish"]`, false},
		{"absent object", `{"namespace":"build"}`, `["trusted","publish"]`, false},
		{"duplicate member", `{"namespace":"build","serviceaccount":{"name":"other","n\u0061me":"deployer"}}`, `["trusted","publish"]`, false},
		{"binding cannot overwrite issuer", `{"namespace":"build","serviceaccount":{"name":"deployer"}}`, `"publish"`, false},
		{"issuer cannot overwrite binding", `{"namespace":"build","serviceaccount":{"name":"deployer"}}`, `"trusted"`, false},
		{"object only", `{"namespace":"build","serviceaccount":[{"name":"deployer"}]}`, `["trusted","publish"]`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := b.matchesClaims(map[string]json.RawMessage{
				"kubernetes.io": json.RawMessage(tt.kubernetes),
				"groups":        json.RawMessage(tt.groups),
			}); got != tt.want {
				t.Fatalf("matched = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestClaimPathTypes(t *testing.T) {
	for _, value := range []string{`null`, `""`, `1`, `true`, `{"a":"1"}`, `[]`, `["1",true]`, `["1",null]`, `["1",{}]`, `[["1"]]`, `["10"]`, `["1 "]`, `["1"][]`, `["1","\ud800"]`, "[\"1\",\"\xff\"]"} {
		b := binding{ClaimPaths: true, IssuerClaims: map[string]string{"/nested/id": "1"}}
		if b.matchesClaims(map[string]json.RawMessage{"nested": json.RawMessage(`{"id":` + value + `}`)}) {
			t.Errorf("accepted non-matching leaf %q", value)
		}
	}
	b := binding{ClaimPaths: true, Claims: map[string]string{"/groups/0": "first"}}
	if b.matchesClaims(map[string]json.RawMessage{"groups": json.RawMessage(`["first"]`)}) {
		t.Fatal("accepted indexing into an array")
	}
	if !b.matchesClaims(map[string]json.RawMessage{"groups": json.RawMessage(`{"0":"first"}`)}) {
		t.Fatal("rejected numeric object name")
	}
}
