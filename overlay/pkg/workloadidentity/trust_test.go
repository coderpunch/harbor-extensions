// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
)

func TestSecretlessPolicy(t *testing.T) {
	disabled := (*Verifier)(nil)
	require.False(t, disabled.SecretlessCreation(true, "project", "federated-ci"))
	require.False(t, disabled.StaticBlocked(7, "robot$proj+deploy", "hash"))
	require.True(t, disabled.StaticBlocked(7, "robot$proj+deploy", NoSecret))

	legacy, err := parse(strings.NewReader(testConfig), http.DefaultClient)
	require.NoError(t, err)
	require.False(t, legacy.StaticBlocked(7, "robot$proj+deploy", "hash"))
	require.JSONEq(t, testConfig, string(legacy.Configuration()))

	cfg := strings.Replace(testConfig, `"bindings":`, `"secretless_prefix":"federated-","bindings":`, 1)
	cfg = strings.Replace(cfg, `"username":`, `"federated_only":true,"username":`, 1)
	policy, err := parse(strings.NewReader(cfg), http.DefaultClient)
	require.NoError(t, err)
	require.True(t, policy.SecretlessCreation(true, "project", "federated-ci"))
	require.False(t, policy.SecretlessCreation(true, "system", "federated-ci"))
	require.False(t, policy.SecretlessCreation(true, "project", "ci"))
	require.True(t, policy.StaticBlocked(7, "another-prefix", "hash"))
	require.True(t, policy.StaticBlocked(8, "robot$proj+deploy", "hash"))
	require.False(t, policy.StaticBlocked(9, "robot$proj+other", "hash"))
	require.JSONEq(t, cfg, string(policy.Configuration()))

	require.NoError(t, Validate([]byte(`{"secretless_prefix":"federated-","bindings":[]}`)))
	for _, invalid := range []string{
		`{"secretless_prefix":"*","bindings":[]}`,
		`{"secretless_prefix":"ci-","bindings":null}`,
		strings.Replace(cfg, `"username":`, `"signing_algorithm":"none","username":`, 1),
		strings.Replace(cfg, `"username":`, `"ca_bundle":"not a certificate","username":`, 1),
		strings.Replace(cfg, `"username":`, `"ca_bundle":"-----BEGIN PRIVATE KEY-----","username":`, 1),
		strings.Replace(cfg, `"username":`, `"federated_only":false,"username":`, 1),
	} {
		require.Error(t, Validate([]byte(invalid)))
	}
}

func TestIsolatedTrustAndProbe(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var requests atomic.Int32
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/keys", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, Algorithm: "ES256", Use: "sig", KeyID: "test"},
			{Key: &key.PublicKey, Algorithm: "ES256", Use: "enc", KeyID: "encryption-only"},
		}})
	}))
	defer s.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}))
	wrong := &x509.Certificate{
		SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "other CA"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, wrong, wrong, &key.PublicKey, key)
	require.NoError(t, err)
	other := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	makeBinding := func(user, path, root, algorithm string) binding {
		return binding{Username: user, Issuer: "https://issuer.example", JWKS: s.URL + path, Audience: "harbor", Subject: "runner", RobotID: 9, RobotName: "robot$demo+ci", CABundle: root, SigningAlgorithm: algorithm}
	}
	cfg, err := json.Marshal(configuration{Bindings: []binding{
		makeBinding("wi-good", "/keys", ca, "ES256"), makeBinding("wi-wrong", "/keys", other, "ES256"),
		makeBinding("wi-alg", "/keys", ca, "RS256"), makeBinding("wi-redirect", "/redirect", ca, "ES256"),
	}})
	require.NoError(t, err)
	require.NoError(t, Validate(cfg))
	v, err := parse(strings.NewReader(string(cfg)), http.DefaultClient)
	require.NoError(t, err)
	_, err = v.Probe(t.Context(), "wi-unknown")
	require.Error(t, err)
	require.Zero(t, requests.Load(), "validation and unknown bindings must not fetch keys")
	count, err := v.Probe(t.Context(), "wi-good")
	require.NoError(t, err)
	require.Equal(t, 1, count)
	now := time.Now().Unix()
	signed := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"iss": "https://issuer.example", "sub": "runner", "aud": "harbor", "iat": now, "exp": now + 180})
	signed.Header["kid"] = "test"
	raw, err := signed.SignedString(key)
	require.NoError(t, err)
	_, ok := v.Verify(t.Context(), "wi-good", raw)
	require.True(t, ok)
	// Changing a binding on an existing private issuer must retain its TLS
	// roots, signature policy, and cache of verification keys.
	replacement, err := json.Marshal(configuration{Bindings: []binding{makeBinding("wi-live", "/keys", ca, "ES256")}})
	require.NoError(t, err)
	updated, err := v.override(replacement)
	require.NoError(t, err)
	_, ok = updated.Verify(t.Context(), "wi-live", raw)
	require.True(t, ok)
	require.Equal(t, int32(2), requests.Load(), "a live edit must not refetch keys")
	for _, root := range []string{"", other} {
		untrusted, err := json.Marshal(configuration{Bindings: []binding{makeBinding("wi-live", "/redirect", root, "ES256")}})
		require.NoError(t, err)
		_, err = v.override(untrusted)
		require.Error(t, err)
	}
	_, ok = v.Verify(t.Context(), "wi-wrong", raw)
	require.False(t, ok)
	_, ok = v.Verify(t.Context(), "wi-alg", raw)
	require.False(t, ok)
	_, err = v.Probe(t.Context(), "wi-alg")
	require.Error(t, err)
	_, err = v.Probe(t.Context(), "wi-redirect")
	require.Error(t, err)
	require.Equal(t, int32(4), requests.Load(), "redirect targets must not be fetched")
}

func TestRuntimePolicy(t *testing.T) {
	original := active
	t.Cleanup(func() { active = original })
	active = nil
	require.NoError(t, ValidateOverride(nil))
	require.Error(t, ValidateOverride([]byte(testConfig)))

	var mounted binding
	require.NoError(t, json.Unmarshal([]byte(testBinding), &mounted))
	mounted.FederatedOnly = true
	other := mounted
	other.Username, other.Issuer, other.JWKS = "wi-other", "https://second.example", "https://second.example/keys"
	other.FederatedOnly = false
	encode := func(bindings ...binding) []byte {
		raw, err := json.Marshal(configuration{SecretlessPrefix: "ci-", Bindings: bindings})
		require.NoError(t, err)
		return raw
	}
	base := encode(mounted, other)
	var err error
	active, err = parse(strings.NewReader(string(base)), http.DefaultClient)
	require.NoError(t, err)
	require.NoError(t, ValidateOverride(base))
	require.Error(t, ValidateOverride([]byte{}))
	require.Error(t, ValidateOverride(make([]byte, limit+1)))
	require.Error(t, ValidateOverride(encode(other)))
	require.Error(t, ValidateOverride([]byte(strings.Replace(string(base), "ci-", "untrusted-", 1))))
	for name, change := range map[string]func(*binding){
		"issuer":       func(b *binding) { b.Issuer = other.Issuer },
		"issuer URL":   func(b *binding) { b.JWKS = "https://unknown.example/keys" },
		"mixed keys":   func(b *binding) { b.JWKS = other.JWKS },
		"root":         func(b *binding) { b.CABundle = "/tmp/root" },
		"audience":     func(b *binding) { b.Audience = "new audience" },
		"algorithm":    func(b *binding) { b.SigningAlgorithm = "ES256" },
		"removed lock": func(b *binding) { b.FederatedOnly = false },
		"changed ID":   func(b *binding) { b.RobotID++ },
		"changed name": func(b *binding) { b.RobotName += "-clone" },
	} {
		b := mounted
		change(&b)
		require.Error(t, ValidateOverride(encode(b, other)), name)
	}

	added := mounted
	added.Username, added.Subject, added.SigningAlgorithm = "wi-backup", "job:backup", "RS256"
	added.RobotID, added.RobotName = 18, "robot$proj+backup"
	added.Claims = map[string]string{"project": "backup"}
	proposed := encode(mounted, added)
	require.NoError(t, ValidateTransition(nil, proposed))
	require.Error(t, ValidateTransition(proposed, nil))
	require.Error(t, ValidateTransition(proposed, base))
	require.Error(t, ValidateTransition([]byte("invalid"), base))
	ctx, err := WithConfig(t.Context(), proposed)
	require.NoError(t, err)
	snapshot := ForContext(ctx)
	require.Same(t, active.bindings[mounted.Username].keys, snapshot.bindings[added.Username].keys)
	require.Same(t, active.bindings[mounted.Username].verifier, snapshot.bindings[added.Username].verifier)
	require.True(t, snapshot.StaticBlocked(added.RobotID, "renamed", ""))
	require.False(t, ForContext(t.Context()).StaticBlocked(added.RobotID, added.RobotName, ""))
	repeated, err := WithConfig(t.Context(), proposed)
	require.NoError(t, err)
	require.Same(t, snapshot, ForContext(repeated))
	proposed[0] = '!'
	require.Error(t, ValidateOverride(proposed))
	_, err = WithConfig(ctx, base)
	require.Error(t, err)
	require.JSONEq(t, string(encode(mounted, added)), string(snapshot.Configuration()))

	added.Disabled = true
	paused := encode(mounted, added)
	before := snapshot.Configuration()
	require.NoError(t, ValidateTransition(before, paused))
	ctx, err = WithConfig(WithExchangeDisabled(ctx), paused)
	require.NoError(t, err)
	require.True(t, ExchangeDisabled(ctx))
	require.True(t, ForContext(ctx).StaticBlocked(0, added.RobotName, ""))
	require.True(t, ForContext(ctx).SecretlessCreation(true, "project", "ci-new"))
	require.True(t, ForContext(ctx).bindings[added.Username].Disabled)

	// Readers keep their own immutable snapshot while a new one replaces
	// the single cache entry. All requests share the mounted key budget.
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			raw := [][]byte{paused, before}[i%2]
			for range 12 {
				current, err := WithConfig(t.Context(), raw)
				if err != nil || ForContext(current).bindings[added.Username].Disabled != (i%2 == 0) {
					t.Error("runtime snapshot leaked between requests")
					return
				}
			}
		})
	}
	wg.Wait()
}
