// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-jose/go-jose/v4"
)

// Include every property that affects outgoing traffic and key selection.
// A discovery document cannot share a cache with an explicit JWKS URL.
type keySource struct {
	url, discovery, issuer, offline, ca, algorithm string
}

func (b binding) keySource() keySource {
	source := keySource{url: b.JWKS, discovery: b.DiscoveryURL, offline: string(b.JWKSKeys), ca: b.CABundle, algorithm: b.SigningAlgorithm}
	if b.DiscoveryURL != "" {
		source.issuer = b.Issuer
	}
	return source
}

func (b *binding) validateKeySource() error {
	switch {
	case b.JWKSKeys != nil:
		if b.JWKS != "" || b.DiscoveryURL != "" || b.CABundle != "" {
			return errors.New("jwks_keys cannot be combined with a URL or CA bundle")
		}
		// A live configuration may be reserialized through a browser or JSONB.
		// Compare canonical public key data, independent of member order.
		keys := jsontext.Value(b.JWKSKeys).Clone()
		if keys.Kind() != '{' || keys.Canonicalize() != nil {
			return errors.New("expected a public JWKS object")
		}
		b.JWKSKeys = json.RawMessage(keys)
	case b.DiscoveryURL != "":
		if b.JWKS != "" || !validURL(b.DiscoveryURL) || b.DiscoveryURL != strings.TrimSuffix(b.Issuer, "/")+"/.well-known/openid-configuration" {
			return errors.New("discovery_url must be the issuer discovery document and replaces jwks_url")
		}
	case !validURL(b.JWKS):
		return errors.New("supply exactly one trusted jwks_url, discovery_url or jwks_keys")
	}
	return nil
}

// Project untrusted JSON onto public JWK fields before using the library
// parser. Some key formats permit embedded private parameters. Never parse
// them as private keys. Online issuers can publish unrelated keys and
// extensions, while an explicit offline policy must be entirely usable.
func publicVerificationKey(fields map[string]json.RawMessage, offline bool) (jose.JSONWebKey, bool) {
	var key jose.JSONWebKey
	for name, value := range fields {
		switch name {
		case "kty", "n", "e", "crv", "x", "y", "kid", "use", "alg", "x5c", "x5t", "x5t#S256":
			if jsontext.Value(value).Kind() == 'n' {
				return key, false
			}
		case "key_ops":
			var ops []string
			if json.Unmarshal(value, &ops) != nil || len(ops) != 1 || ops[0] != "verify" {
				return key, false
			}
		default:
			if offline {
				return key, false
			}
			switch strings.ToLower(name) {
			case "d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv":
				return key, false
			}
			delete(fields, name)
		}
	}
	raw, err := json.Marshal(fields)
	if err != nil || json.Unmarshal(raw, &key) != nil {
		return key, false
	}
	return key, true
}

func verificationKeys(raw []byte, algorithm string, offline bool) (*jose.JSONWebKeySet, error) {
	var doc struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}
	if err := jsonv2.Unmarshal(raw, &doc, jsonv2.RejectUnknownMembers(offline)); err != nil || len(doc.Keys) == 0 {
		return nil, errors.New("invalid public JWKS document")
	}
	if offline && len(doc.Keys) > 32 {
		return nil, errors.New("jwks_keys permits at most 32 public verification keys")
	}
	seen := make(map[string]bool)
	set := &jose.JSONWebKeySet{}
	for _, fields := range doc.Keys {
		key, ok := publicVerificationKey(fields, offline)
		if !ok || !allowsVerificationKey(key, algorithm) {
			if offline {
				return nil, errors.New("jwks_keys requires compatible public signing keys only")
			}
			continue
		}
		if offline && (seen[key.KeyID] || (len(doc.Keys) > 1 && strings.TrimSpace(key.KeyID) == "")) {
			return nil, errors.New("jwks_keys requires distinct key IDs for rotation")
		}
		seen[key.KeyID] = true
		set.Keys = append(set.Keys, key)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("no compatible verification keys")
	}
	return set, nil
}

// Read only the mounted discovery URL, on the same bounded refresh cycle
// as JWKS. A discovery response cannot redirect, add credentials, select a
// new host or change the issuer. Both requests share a single time budget.
func (t *keyTransport) discover(req *http.Request) (*http.Request, error) {
	resp, err := t.RoundTripper.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("discovery endpoint refused request")
	}
	const maxDocument = 64 << 10
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxDocument+1))
	var metadata struct {
		Issuer string `json:"issuer"`
		JWKS   string `json:"jwks_uri"`
	}
	if err != nil || len(raw) > maxDocument || jsonv2.Unmarshal(raw, &metadata) != nil || metadata.Issuer != t.issuer || !validURL(metadata.JWKS) {
		return nil, errors.New("invalid issuer discovery document")
	}
	u, err := url.Parse(metadata.JWKS)
	if err != nil || u.Host != req.URL.Host {
		return nil, errors.New("discovered JWKS must use the issuer origin")
	}
	return http.NewRequestWithContext(req.Context(), http.MethodGet, metadata.JWKS, nil)
}
