// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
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
	"github.com/stretchr/testify/require"
)

func TestAPITrustIsMounted(t *testing.T) {
	var original binding
	require.NoError(t, json.Unmarshal([]byte(testBinding), &original))
	policy := func(entries ...binding) []byte {
		t.Helper()
		raw, err := json.Marshal(configuration{Bindings: entries})
		require.NoError(t, err)
		return raw
	}
	load := func(entries ...binding) *Verifier {
		t.Helper()
		v, err := parse(bytes.NewReader(policy(entries...)), http.DefaultClient)
		require.NoError(t, err)
		return v
	}
	legacy := load(original)
	require.False(t, legacy.APIEnabled())
	api := original
	api.APIAccess = true
	require.Error(t, Validate(policy(api)), "API login requires a static credential lock")
	api.FederatedOnly = true
	_, err := legacy.override(policy(api))
	require.Error(t, err, "a registry-only policy cannot authorize REST access through a live override")

	other := original
	other.Username, other.Subject, other.JWKS = "wi-other", "different", "https://keys.example/other"
	mounted := load(api, other)
	require.True(t, mounted.APIEnabled())
	// Both issuer policies already authorize registry access. Only the
	// explicitly mounted key source can also delegate API access.
	other.APIAccess, other.FederatedOnly = true, true
	_, err = mounted.override(policy(api, other))
	require.Error(t, err)
	require.Error(t, Validate(policy(api, other)), "conflicting API key sources for one issuer/audience")
	other.JWKS = api.JWKS
	live, err := mounted.override(policy(api, other))
	require.NoError(t, err)
	require.JSONEq(t, string(policy(api, other)), string(live.Configuration()))

	auth := apiAudience{api.Issuer, api.Audience}
	require.Len(t, mounted.apiBindings, 1)
	require.Len(t, live.apiBindings, 2)
	api.APIAccess = false
	restricted, err := mounted.override(policy(api))
	require.NoError(t, err)
	require.Empty(t, restricted.apiBindings)
	require.Contains(t, restricted.apiTrust, auth)
}

func TestAPISelection(t *testing.T) {
	makeKey := func() *ecdsa.PrivateKey {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		return key
	}
	key := makeKey()
	var fetches atomic.Int32
	keys := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches.Add(1)
		if r.Header.Get("Authorization") != "" || r.URL.Path != "/keys" {
			t.Error("unexpected key request")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, Algorithm: "ES256", Use: "sig", KeyID: "issuer"},
		}})
	}))
	defer keys.Close()
	api := binding{
		Username: "wi-builder", Issuer: "https://workloads.example", JWKS: keys.URL + "/keys",
		Audience: "urn:harbor:workload", Subject: "pipeline", Claims: map[string]string{"team": "build"},
		SigningAlgorithm: "ES256", FederatedOnly: true, APIAccess: true,
		RobotID: 4, RobotName: "robot$demo+build",
	}
	other := api
	other.Username, other.RobotID, other.RobotName = "wi-system", 9, "robot$global"
	other.Level = "system"
	other.Claims = map[string]string{"team": "export"}
	legacy := api
	legacy.Username, legacy.APIAccess = "wi-legacy", false
	deactivated := api
	deactivated.Username, deactivated.Disabled = "wi-suspended", true
	policy := func(entries ...binding) *Verifier {
		t.Helper()
		raw, err := json.Marshal(configuration{AllowSystemRobots: true, Bindings: entries})
		require.NoError(t, err)
		v, err := parse(bytes.NewReader(raw), keys.Client())
		require.NoError(t, err)
		return v
	}
	now := time.Now().Unix()
	claims := jwt.MapClaims{"sub": api.Subject, "iss": api.Issuer, "aud": api.Audience,
		"team": "build", "iat": now - 5, "exp": now + 240}
	sign := func(c jwt.MapClaims, signer *ecdsa.PrivateKey) string {
		t.Helper()
		tok := jwt.NewWithClaims(jwt.SigningMethodES256, c)
		tok.Header["kid"] = "issuer"
		raw, err := tok.SignedString(signer)
		require.NoError(t, err)
		return raw
	}
	signed := sign(claims, key)
	v := policy(api, legacy, other, deactivated)
	requireAPI := func(v *Verifier, ctx context.Context, user, raw string, result APIResult, robot int64) {
		t.Helper()
		target, got := v.VerifyAPI(ctx, user, raw)
		require.Equal(t, result, got)
		require.Equal(t, robot, target.ID)
		require.Equal(t, robot == other.RobotID, target.System)
	}
	ctx := t.Context()
	// Neither malformed input, nonmatching identities nor a paused
	// exchange may cause a new network request or reach a password path.
	requireAPI(v, WithExchangeDisabled(ctx), "", signed, APIDenied, 0)
	requireAPI(v, ctx, legacy.Username, signed, APIDenied, 0)
	requireAPI(v, ctx, deactivated.Username, signed, APIDenied, 0)
	requireAPI(v, ctx, other.Username, signed, APIDenied, 0)
	for _, raw := range []string{"", "invalid", "a....b", "a.#.b", strings.Repeat("a", 16385),
		"a." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"a","iss":"duplicate","sub":"sub","aud":"aud"}`)) + ".b"} {
		requireAPI(v, ctx, "", raw, APIDenied, 0)
	}
	for _, values := range []jwt.MapClaims{
		{"team": "ops"}, {"team": []string{"build"}}, {"sub": "unknown"},
		{"aud": []string{"portal", api.Audience}}, {"aud": []string{api.Audience, api.Audience}},
		{"iss": nil}, {"sub": nil}, {"aud": nil},
	} {
		c := maps.Clone(claims)
		maps.Copy(c, values)
		requireAPI(v, ctx, "", sign(c, key), APIDenied, 0)
	}
	for _, values := range []jwt.MapClaims{{"iss": "https://other.example"}, {"aud": "portal"}} {
		c := maps.Clone(claims)
		maps.Copy(c, values)
		raw := sign(c, key)
		requireAPI(v, ctx, "", raw, APINativeOIDC, 0)
		requireAPI(v, ctx, api.Username, raw, APIDenied, 0)
	}
	require.Zero(t, fetches.Load())
	requireAPI(v, ctx, "", signed, APIAuthenticated, api.RobotID)
	requireAPI(v, ctx, api.Username, signed, APIAuthenticated, api.RobotID)
	c := maps.Clone(claims)
	c["team"], c["aud"] = "export", []string{api.Audience}
	requireAPI(v, ctx, "", sign(c, key), APIAuthenticated, other.RobotID)
	requireAPI(v, ctx, "", sign(claims, makeKey()), APIDenied, 0)
	for _, values := range []jwt.MapClaims{{"exp": now - 1}, {"iat": now + 60}, {"nbf": now + 60}, {"exp": now + 3600}} {
		c = maps.Clone(claims)
		maps.Copy(c, values)
		requireAPI(v, ctx, "", sign(c, key), APIDenied, 0)
	}

	// Two eligible bindings have no implicit order. Basic explicitly
	// selects one of the aliases, while Bearer rejects the ambiguity.
	other.Claims = nil
	ambiguous := policy(api, other)
	requireAPI(ambiguous, ctx, "", signed, APIDenied, 0)
	requireAPI(ambiguous, ctx, api.Username, signed, APIAuthenticated, api.RobotID)
	requireAPI(ambiguous, ctx, other.Username, signed, APIAuthenticated, other.RobotID)
	// Removing API access does not reopen password authentication or
	// silently admit the old credential to Harbor's OIDC authentication.
	deactivated.APIAccess = false
	disabled := policy(deactivated)
	requireAPI(disabled, ctx, "", signed, APIDenied, 0)
	mounted := policy(api)
	api.APIAccess = false
	raw, err := json.Marshal(configuration{AllowSystemRobots: true, Bindings: []binding{api}})
	require.NoError(t, err)
	restricted, err := mounted.override(raw)
	require.NoError(t, err)
	requireAPI(restricted, ctx, "", signed, APIDenied, 0)
	require.True(t, restricted.StaticBlocked(api.RobotID, api.RobotName, ""))
	_, ok := restricted.Verify(ctx, api.Username, signed)
	require.True(t, ok)
}
