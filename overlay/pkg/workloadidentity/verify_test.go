// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
)

const testBinding = `{
	"username":"wi-deploy", "issuer":"https://issuer.example",
	"jwks_url":"https://keys.example/jwks", "audience":"urn:harbor:abc",
	"subject":"system:serviceaccount:ns:deploy", "claims":{"role":"builder"},
	"robot_id":7, "robot_name":"robot$proj+deploy"
}`

const testConfig = `{"bindings":[` + testBinding + `]}`

func TestInvalidConfig(t *testing.T) {
	for name, config := range map[string]string{
		"empty":              `{"bindings":[]}`,
		"duplicate username": `{"bindings":[` + testBinding + "," + testBinding + `]}`,
		"unknown field":      strings.Replace(testConfig, `"claims"`, `"typo":true,"claims"`, 1),
		"trailing JSON":      testConfig + "{}",
		"insecure issuer":    strings.Replace(testConfig, "https://issuer", "http://issuer", 1),
		"insecure keys":      strings.Replace(testConfig, "https://keys", "http://keys", 1),
		"missing host":       strings.Replace(testConfig, "keys.example", "", 1),
		"empty subject":      strings.Replace(testConfig, "system:serviceaccount:ns:deploy", "", 1),
		"empty audience":     strings.Replace(testConfig, "urn:harbor:abc", "", 1),
		"invalid robot ID":   strings.Replace(testConfig, `"robot_id":7`, `"robot_id":0`, 1),
		"unreserved login":   strings.Replace(testConfig, "wi-deploy", "admin", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parse(strings.NewReader(config), http.DefaultClient); err == nil {
				t.Fatal("accepted invalid configuration")
			}
		})
	}
}

func TestVerify(t *testing.T) {
	key := func() *rsa.PrivateKey {
		t.Helper()
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	current, next := key(), key()
	var rotated atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/jwks" || r.Header.Get("Authorization") != "" {
			t.Error("expected a GET to /jwks without credentials")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		kid, k := "current", current
		if rotated.Load() {
			kid, k = "next", next
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &k.PublicKey, KeyID: kid, Use: "sig", Algorithm: "RS256"},
		}}); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	config := strings.Replace(testConfig, "https://keys.example", server.URL, 1)
	v, err := parse(strings.NewReader(config), server.Client())
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().Unix()
	claims := jwt.MapClaims{
		"iss": "https://issuer.example", "sub": "system:serviceaccount:ns:deploy",
		"aud": "urn:harbor:abc", "role": "builder", "iat": now - 60, "exp": now + 600,
	}
	sign := func(t *testing.T, c jwt.MapClaims, alg jwt.SigningMethod, kid string, k *rsa.PrivateKey) string {
		t.Helper()
		token := jwt.NewWithClaims(alg, c)
		token.Header["kid"] = kid
		raw, err := token.SignedString(k)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	check := func(t *testing.T, user, raw string, want bool) {
		t.Helper()
		target, ok := v.Verify(t.Context(), user, raw)
		if ok != want || ok && (target.ID != 7 || target.Name != "robot$proj+deploy") {
			t.Fatalf("got (%+v, %v), expected verified=%v", target, ok, want)
		}
	}
	valid := sign(t, claims, jwt.SigningMethodRS256, "current", current)
	check(t, "wi-deploy", valid, true)
	check(t, "wi-unknown", valid, false)
	check(t, "wi-deploy", "invalid", false)
	check(t, "wi-deploy", sign(t, claims, jwt.SigningMethodRS256, "current", next), false)
	check(t, "wi-deploy", sign(t, claims, jwt.SigningMethodRS512, "current", current), false)

	for name, changes := range map[string]jwt.MapClaims{
		"issuer":             {"iss": "https://other.example"},
		"subject":            {"sub": "system:serviceaccount:ns:other"},
		"audience":           {"aud": "urn:harbor:other"},
		"multiple audiences": {"aud": []string{"urn:harbor:abc", "other"}},
		"wrong role":         {"role": "reader"},
		"missing role":       {"role": nil},
		"non-string role":    {"role": []string{"builder"}},
		"expired":            {"iat": now - 300, "exp": now - 60},
		"missing expiry":     {"exp": nil},
		"missing issue time": {"iat": nil},
		"future issue time":  {"iat": now + 450},
		"future validity":    {"nbf": now + 450},
		"long lifetime":      {"exp": now + 3600},
	} {
		t.Run(name, func(t *testing.T) {
			c := maps.Clone(claims)
			for field, value := range changes {
				if value == nil {
					delete(c, field)
				} else {
					c[field] = value
				}
			}
			check(t, "wi-deploy", sign(t, c, jwt.SigningMethodRS256, "current", current), false)
		})
	}

	// A new key ID should cause a refresh without a Harbor restart.
	rotated.Store(true)
	projected := maps.Clone(claims)
	projected["aud"] = []string{"urn:harbor:abc"}
	check(t, "wi-deploy", sign(t, projected, jwt.SigningMethodRS256, "next", next), true)
}
