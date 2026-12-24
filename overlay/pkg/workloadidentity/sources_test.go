// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func sourceTrial(t *testing.T) (binding, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	set, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &key.PublicKey, Algorithm: "ES256", Use: "sig", KeyID: "current"},
	}})
	require.NoError(t, err)
	return binding{
		Username: "wi-release", RobotID: 42, RobotName: "robot$demo+release",
		Issuer: "https://issuer.example", Audience: "urn:harbor:release", Subject: "ci",
		FederatedOnly: true, APIAccess: true, JWKSKeys: set, SigningAlgorithm: "ES256",
		ClaimPaths: true, IssuerClaims: map[string]string{"/context/org": "example"},
		Claims: map[string]string{"/context/roles": "publish"},
	}, key
}

func sourceConfig(t *testing.T, bindings ...binding) []byte {
	t.Helper()
	raw, err := json.Marshal(configuration{Bindings: bindings})
	require.NoError(t, err)
	return raw
}

func sourceToken(t *testing.T, b binding, private *ecdsa.PrivateKey, kid string, change jwt.MapClaims) string {
	t.Helper()
	now := time.Now().Unix()
	claims := jwt.MapClaims{
		"iss": b.Issuer, "aud": b.Audience, "sub": b.Subject, "iat": now - 1, "exp": now + 240,
		"context": map[string]any{"org": "example", "roles": []string{"read", "publish"}},
	}
	maps.Copy(claims, change)
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	signed, err := tok.SignedString(private)
	require.NoError(t, err)
	return signed
}

func TestOfflineIssuerTrust(t *testing.T) {
	b, key := sourceTrial(t)
	_, other := sourceTrial(t)
	v, err := parse(bytes.NewReader(sourceConfig(t, b)), nil)
	require.NoError(t, err)
	require.Nil(t, v.bindings[b.Username].keys.client)
	n, err := v.Probe(t.Context(), b.Username)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	check := func(t *testing.T, v *Verifier, token string, want bool) {
		t.Helper()
		target, ok := v.Verify(t.Context(), b.Username, token)
		require.Equal(t, want, ok)
		for _, user := range []string{b.Username, ""} {
			api, result := v.VerifyAPI(t.Context(), user, token)
			if want {
				require.Equal(t, APIAuthenticated, result)
				require.Equal(t, b.RobotID, api.ID)
				require.Equal(t, target.ID, api.ID)
			} else {
				require.Equal(t, APIDenied, result)
				require.Zero(t, api)
			}
		}
	}
	current := sourceToken(t, b, key, "current", nil)
	check(t, v, current, true)
	check(t, v, sourceToken(t, b, key, "", nil), true)
	check(t, v, sourceToken(t, b, key, "next", nil), false)
	check(t, v, sourceToken(t, b, other, "current", nil), false)
	for _, change := range []jwt.MapClaims{
		{"context": map[string]any{"org": "other", "roles": []string{"publish"}}},
		{"context": map[string]any{"org": "example", "roles": []string{"read"}}},
		{"context": map[string]any{"org": "example", "roles": []any{"publish", false}}},
		{"context": map[string]any{"roles": "publish"}},
		{"context": nil},
		{"exp": time.Now().Add(-time.Minute).Unix()},
	} {
		check(t, v, sourceToken(t, b, key, "current", change), false)
	}
	// JSON member order does not affect a mounted public key. Neither
	// replacing keys nor clearing inherited issuer requirements is a live edit.
	var doc map[string][]map[string]any
	require.NoError(t, json.Unmarshal(b.JWKSKeys, &doc))
	reordered := b
	reordered.JWKSKeys, err = json.Marshal(doc)
	require.NoError(t, err)
	live, err := v.override(sourceConfig(t, reordered))
	require.NoError(t, err)
	require.Same(t, v.bindings[b.Username].keys, live.bindings[b.Username].keys)
	check(t, live, current, true)
	noRules := b
	noRules.IssuerClaims = nil
	_, err = v.override(sourceConfig(t, noRules))
	require.Error(t, err)
	noRules.Username = "wi-other"
	require.Error(t, Validate(sourceConfig(t, b, noRules)))
	disabledPaths := b
	disabledPaths.ClaimPaths = false
	_, err = v.override(sourceConfig(t, disabledPaths))
	require.Error(t, err)
	rotated := b
	rotated.JWKSKeys, err = json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &key.PublicKey, KeyID: "current"},
		{Key: &other.PublicKey, KeyID: "next"},
	}})
	require.NoError(t, err)
	_, err = v.override(sourceConfig(t, rotated))
	require.Error(t, err)
	rotatedV, err := parse(bytes.NewReader(sourceConfig(t, rotated)), nil)
	require.NoError(t, err)
	n, err = rotatedV.Probe(t.Context(), b.Username)
	require.NoError(t, err)
	require.Equal(t, 2, n)
	check(t, rotatedV, current, true)
	check(t, rotatedV, sourceToken(t, b, other, "next", nil), true)
	check(t, rotatedV, sourceToken(t, b, other, "", nil), false)
}

func TestKeySourceConstraints(t *testing.T) {
	b, key := sourceTrial(t)
	for test, change := range map[string]func(*binding){
		"source required":     func(b *binding) { b.JWKSKeys = nil },
		"remote and local":    func(b *binding) { b.JWKS = "https://issuer.example/keys" },
		"discovery and local": func(b *binding) { b.DiscoveryURL = b.Issuer + "/.well-known/openid-configuration" },
		"discovery and direct": func(b *binding) {
			b.JWKSKeys = nil
			b.JWKS = b.Issuer + "/keys"
			b.DiscoveryURL = b.Issuer + "/.well-known/openid-configuration"
		},
		"wrong discovery origin": func(b *binding) {
			b.JWKSKeys = nil
			b.DiscoveryURL = "https://other.example/.well-known/openid-configuration"
		},
		"wrong discovery path": func(b *binding) { b.JWKSKeys = nil; b.DiscoveryURL = b.Issuer + "/metadata" },
		"offline roots":        func(b *binding) { b.CABundle = "ignored" },
		"algorithm":            func(b *binding) { b.SigningAlgorithm = "RS256" },
		"empty set":            func(b *binding) { b.JWKSKeys = []byte(`{"keys":[]}`) },
		"private input": func(b *binding) {
			b.JWKSKeys, _ = json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key}}})
		},
		"unsupported input": func(b *binding) { b.JWKSKeys = []byte(`{"keys":[{"kty":"oct","k":"abc"}]}`) },
		"wrong key_ops": func(b *binding) {
			b.JWKSKeys = bytes.Replace(b.JWKSKeys, []byte(`"kty":`), []byte(`"key_ops":["sign"],"kty":`), 1)
		},
		"encryption": func(b *binding) { b.JWKSKeys = bytes.Replace(b.JWKSKeys, []byte(`"sig"`), []byte(`"enc"`), 1) },
		"duplicate kid": func(b *binding) {
			b.JWKSKeys, _ = json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "a"}, {Key: &key.PublicKey, KeyID: "a"}}})
		},
		"ambiguous member": func(b *binding) {
			b.JWKSKeys = bytes.Replace(b.JWKSKeys, []byte(`"kty":`), []byte(`"kty":"EC","kty":`), 1)
		},
	} {
		t.Run(test, func(t *testing.T) {
			bad := b
			change(&bad)
			require.Error(t, Validate(sourceConfig(t, bad)))
		})
	}
}

func TestDiscoveryConstrainedToIssuer(t *testing.T) {
	b, key := sourceTrial(t)
	var requests atomic.Int32
	var mode atomic.Value
	mode.Store("normal")
	set := b.JWKSKeys
	discoveryPath := "/realms/ci/.well-known/openid-configuration"
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Method != "GET" {
			t.Error("unexpected discovery request")
		}
		w.Header().Set("Content-Type", "application/json")
		issuer := "https://" + r.Host + "/realms/ci"
		switch r.URL.Path {
		case discoveryPath:
			uri := issuer + "/keys"
			switch mode.Load().(string) {
			case "redirect":
				http.Redirect(w, r, uri, http.StatusFound)
				return
			case "wrong issuer":
				issuer += "/"
			case "wrong origin":
				uri = "https://other.invalid/keys"
			case "insecure":
				uri = "http://" + r.Host + "/realms/ci/keys"
			case "userinfo":
				uri = "https://other@" + r.Host + "/realms/ci/keys"
			case "duplicate":
				fmt.Fprintf(w, `{"issuer":%q,"issuer":%q,"jwks_uri":%q}`, issuer, issuer, uri)
				return
			case "oversized":
				_, _ = w.Write([]byte(strings.Repeat(" ", (64<<10)+1)))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"issuer": issuer, "jwks_uri": uri, "extra": true})
		case "/realms/ci/keys":
			_, _ = w.Write(set)
		default:
			t.Errorf("unexpected path %q", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer s.Close()
	b.Issuer = s.URL + "/realms/ci"
	b.DiscoveryURL = s.URL + discoveryPath
	b.JWKSKeys = nil
	cfg := sourceConfig(t, b)
	require.NoError(t, Validate(cfg))
	load := func() *Verifier {
		v, err := parse(bytes.NewReader(cfg), s.Client())
		require.NoError(t, err)
		return v
	}
	v := load()
	require.Zero(t, requests.Load())
	n, err := v.Probe(t.Context(), b.Username)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, int32(2), requests.Load())
	signed := sourceToken(t, b, key, "current", nil)
	_, ok := v.Verify(t.Context(), b.Username, signed)
	require.True(t, ok)
	_, result := v.VerifyAPI(t.Context(), "", signed)
	require.Equal(t, APIAuthenticated, result)
	require.Equal(t, int32(4), requests.Load(), "one refresh; reuse validated keys")
	for _, name := range []string{"redirect", "wrong issuer", "wrong origin", "insecure", "userinfo", "duplicate", "oversized"} {
		t.Run(name, func(t *testing.T) {
			mode.Store(name)
			n := requests.Load()
			_, err := load().Probe(t.Context(), b.Username)
			require.Error(t, err)
			require.Equal(t, n+1, requests.Load())
		})
	}
}

// Public metadata extensions from a remote issuer may be ignored. A remote
// signing key must never be accepted on the strength of private fields.
func TestPublicVerificationKeysOnly(t *testing.T) {
	b, _ := sourceTrial(t)
	add := func(fields string) []byte {
		return bytes.Replace(b.JWKSKeys, []byte(`"kty":`), []byte(fields+`,"kty":`), 1)
	}
	good := add(`"key_ops":["verify"]`)
	keys, err := verificationKeys(good, b.SigningAlgorithm, true)
	require.NoError(t, err)
	require.Len(t, keys.Keys, 1)
	extended := add(`"provider":"example"`)
	_, err = verificationKeys(extended, b.SigningAlgorithm, false)
	require.NoError(t, err)
	_, err = verificationKeys(extended, b.SigningAlgorithm, true)
	require.Error(t, err)
	for _, fields := range []string{`"d":""`, `"K":"invalid"`, `"key_ops":["encrypt"]`, `"key_ops":["sign","verify"]`, `"n":null`, `"kty":"EC"`} {
		_, err := verificationKeys(add(fields), b.SigningAlgorithm, false)
		require.Error(t, err, fields)
	}
	// Mixed JWKS documents can still supply the public verification key.
	mixed := bytes.Replace(good, []byte(`"keys":[`), []byte(`"keys":[{"kty":"oct","k":"reject"},`), 1)
	keys, err = verificationKeys(mixed, b.SigningAlgorithm, false)
	require.NoError(t, err)
	require.Len(t, keys.Keys, 1)
	_, err = verificationKeys(mixed, b.SigningAlgorithm, true)
	require.Error(t, err)
}

func TestSignedClaimNamesMustBeUnique(t *testing.T) {
	b, key := sourceTrial(t)
	v, err := parse(bytes.NewReader(sourceConfig(t, b)), nil)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, nil)
	require.NoError(t, err)
	now := time.Now().Unix()
	for _, extra := range []string{`"sub":"other",`, `"unrelated":{"alias":"a","alias":"b"},`} {
		data := fmt.Sprintf(`{%s"iss":%q,"aud":%q,"sub":%q,"iat":%d,"exp":%d,"context":{"org":"example","roles":"publish"}}`, extra, b.Issuer, b.Audience, b.Subject, now, now+180)
		sig, err := signer.Sign([]byte(data))
		require.NoError(t, err)
		signed, err := sig.CompactSerialize()
		require.NoError(t, err)
		_, ok := v.Verify(t.Context(), b.Username, signed)
		require.False(t, ok)
		_, result := v.VerifyAPI(t.Context(), "", signed)
		require.Equal(t, APIDenied, result)
	}
}
