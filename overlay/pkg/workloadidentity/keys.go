// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"golang.org/x/time/rate"
)

// RemoteKeySet refreshes on a signature miss. Bound outbound traffic when
// invalid requests arrive and retire cached keys even without a miss.
type rotatingKeys struct {
	offline   *jose.JSONWebKeySet
	algorithm jose.SignatureAlgorithm
	client    *http.Client
	url       string
	mu        sync.Mutex
	until     time.Time
	set       *oidc.RemoteKeySet
}

func trustedTransport(bundle string) (*http.Transport, error) {
	if len(bundle) > 64*1024 {
		return nil, errors.New("CA bundle exceeds 64 KiB")
	}
	pool := x509.NewCertPool()
	pemBytes := bytes.TrimSpace([]byte(bundle))
	if len(pemBytes) == 0 {
		return nil, errors.New("empty CA bundle")
	}
	for len(pemBytes) > 0 {
		block, rest := pem.Decode(pemBytes)
		if !bytes.HasPrefix(pemBytes, []byte("-----BEGIN CERTIFICATE-----")) ||
			block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 ||
			bytes.Count(pemBytes[:len(pemBytes)-len(rest)], []byte("-----BEGIN ")) != 1 {
			return nil, errors.New("expected only PEM certificates in CA bundle")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA {
			return nil, errors.New("expected CA certificates")
		}
		pool.AddCert(cert)
		pemBytes = bytes.TrimSpace(rest)
	}
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("cannot configure isolated issuer TLS transport")
	}
	tr := base.Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
	return tr, nil
}

func newKeys(client *http.Client, source keySource) (*rotatingKeys, error) {
	if source.offline != "" {
		set, err := verificationKeys([]byte(source.offline), source.algorithm, true)
		if err != nil {
			return nil, err
		}
		return &rotatingKeys{offline: set, algorithm: jose.SignatureAlgorithm(source.algorithm)}, nil
	}
	endpoint := source.url
	if source.discovery != "" {
		endpoint = source.discovery
	}
	transport := client.Transport
	if source.ca != "" {
		isolated, err := trustedTransport(source.ca)
		if err != nil {
			return nil, err
		}
		transport = isolated
	}
	if transport == nil {
		transport = http.DefaultTransport
	}
	c := &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &keyTransport{RoundTripper: transport, limit: rate.NewLimiter(1, 4), algorithm: source.algorithm, issuer: source.issuer},
	}
	return &rotatingKeys{client: c, url: endpoint}, nil
}

func (k *rotatingKeys) VerifySignature(ctx context.Context, token string) ([]byte, error) {
	if k.offline != nil {
		signed, err := jose.ParseSigned(token, []jose.SignatureAlgorithm{k.algorithm})
		if err != nil || len(signed.Signatures) != 1 {
			return nil, errors.New("expected one signed workload token")
		}
		if len(k.offline.Keys) == 1 && signed.Signatures[0].Header.KeyID == "" {
			return signed.Verify(k.offline.Keys[0])
		}
		return signed.Verify(k.offline)
	}
	k.mu.Lock()
	if time.Now().After(k.until) {
		k.set = oidc.NewRemoteKeySet(oidc.ClientContext(context.Background(), k.client), k.url)
		k.until = time.Now().Add(5 * time.Minute)
	}
	current := k.set
	k.mu.Unlock()
	return current.VerifySignature(ctx, token)
}

// Probe checks the very same TLS roots, key filters and egress restrictions
// used for logins. Only configured names can select a mounted endpoint.
func (v *Verifier) Probe(ctx context.Context, user string) (int, error) {
	if v == nil {
		return 0, errors.New("workload identity is disabled")
	}
	b, ok := v.bindings[user]
	if !ok {
		return 0, errors.New("unknown binding")
	}
	if b.keys.offline != nil {
		return len(b.keys.offline.Keys), nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, b.keys.url, nil)
	if err != nil {
		return 0, errors.New("invalid key endpoint")
	}
	resp, err := b.keys.client.Do(req)
	if err != nil {
		return 0, errors.New("could not load usable verification keys")
	}
	defer resp.Body.Close()
	var keys jose.JSONWebKeySet
	if resp.StatusCode != http.StatusOK || json.NewDecoder(resp.Body).Decode(&keys) != nil || len(keys.Keys) == 0 {
		return 0, errors.New("no usable verification keys")
	}
	return len(keys.Keys), nil
}

type keyTransport struct {
	issuer string
	http.RoundTripper
	limit     *rate.Limiter
	algorithm string
}

func allowsVerificationKey(key jose.JSONWebKey, algorithm string) bool {
	if !key.IsPublic() || !key.Valid() || (key.Use != "" && key.Use != "sig") ||
		(key.Algorithm != "" && key.Algorithm != algorithm) {
		return false
	}
	switch k := key.Key.(type) {
	case *rsa.PublicKey:
		return algorithm == oidc.RS256 && k.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		return algorithm == oidc.ES256 && k.Curve == elliptic.P256()
	}
	return false
}

func (t *keyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !t.limit.Allow() {
		return nil, errors.New("JWKS refresh rate exceeded")
	}
	if t.issuer != "" {
		discovered, err := t.discover(req)
		if err != nil {
			return nil, err
		}
		req = discovered
	}
	resp, err := t.RoundTripper.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("key endpoint refused request")
	}
	const maxSize = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil || len(raw) > maxSize {
		return nil, errors.New("invalid JWKS response")
	}
	usable, err := verificationKeys(raw, t.algorithm, false)
	if err != nil {
		return nil, err
	}
	data, err := json.Marshal(usable)
	if err != nil {
		return nil, errors.New("could not normalize JWKS")
	}
	resp.Body = io.NopCloser(bytes.NewReader(data))
	resp.Header.Set("Content-Type", "application/json")
	resp.ContentLength = int64(len(data))
	return resp, nil
}
