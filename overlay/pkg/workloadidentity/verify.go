// SPDX-License-Identifier: Apache-2.0

// Package workloadidentity exchanges an issuer-signed identity for a pinned
// Harbor robot. Harbor still owns the robot and all authorization decisions.
package workloadidentity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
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
	Username         string            `json:"username"`
	Issuer           string            `json:"issuer"`
	JWKS             string            `json:"jwks_url"`
	Subject          string            `json:"subject"`
	Audience         string            `json:"audience"`
	Claims           map[string]string `json:"claims,omitempty"`
	SigningAlgorithm string            `json:"signing_algorithm,omitempty"`
	CABundle         string            `json:"ca_bundle,omitempty"`
	Disabled         bool              `json:"disabled,omitempty"`
	FederatedOnly    bool              `json:"federated_only,omitempty"`
	APIAccess        bool              `json:"api_access,omitempty"`
	Level            string            `json:"level,omitempty"`
	RobotID          int64             `json:"robot_id"`
	RobotName        string            `json:"robot_name"`
	keys             *rotatingKeys
	verifier         *oidc.IDTokenVerifier
}

type configuration struct {
	AllowSystemRobots      bool      `json:"allow_system_robots,omitempty"`
	SecretlessSystemPrefix string    `json:"secretless_system_prefix,omitempty"`
	SecretlessPrefix       string    `json:"secretless_prefix,omitempty"`
	Bindings               []binding `json:"bindings"`
}

// Keep each issuer's entire trust policy together. Checking URLs, roots,
// algorithms and audiences independently would allow mixing multiple issuers.
type issuerTrust struct{ issuer, jwks, ca, algorithm, audience string }

func (b binding) trust() issuerTrust {
	return issuerTrust{b.Issuer, b.JWKS, b.CABundle, b.SigningAlgorithm, b.Audience}
}

type Verifier struct {
	bindings      map[string]binding
	config        configuration
	blockedByName map[string]bool
	blockedByID   map[int64]bool
	locked        map[robotIdentity]bool
	trusted       map[issuerTrust]binding
	apiTrust      map[apiAudience]issuerTrust
	apiBindings   map[apiPrincipal][]binding
	overrides     overrideCache
}

var active *Verifier

func init() {
	if path, enabled := os.LookupEnv("HARBOR_WORKLOAD_IDENTITY_CONFIG"); enabled {
		v, err := Load(path)
		if err != nil {
			log.Fatal("invalid workload identity configuration: ", err)
		}
		active = v
	}
}

// Active returns the immutable policy read once at startup. Nil means disabled.
func Active() *Verifier { return active }

type Target struct {
	ID     int64
	System bool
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

const limit = 1 << 20

func parse(r io.Reader, client *http.Client) (*Verifier, error) {
	return parsePolicy(r, client, nil)
}

// An override reuses the mounted verifiers, TLS roots, refresh budgets and
// key caches. The runtime path never creates a new issuer or network client.
func parsePolicy(r io.Reader, client *http.Client, base *Verifier) (*Verifier, error) {
	var cfg configuration
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("cannot read bindings")
	}
	if problems, err := strict.UnmarshalStrict(data, &cfg); err != nil || len(problems) > 0 || cfg.Bindings == nil {
		return nil, errors.New("expected strict JSON with a bindings array")
	}
	if len(cfg.Bindings) == 0 && cfg.SecretlessPrefix == "" && cfg.SecretlessSystemPrefix == "" {
		return nil, errors.New("expected at least one binding or a secretless robot prefix")
	}
	if cfg.SecretlessPrefix != "" && !prefixPattern.MatchString(cfg.SecretlessPrefix) {
		return nil, errors.New("secretless_prefix must be a lowercase name ending in a hyphen")
	}
	if cfg.SecretlessSystemPrefix != "" && (!cfg.AllowSystemRobots || !prefixPattern.MatchString(cfg.SecretlessSystemPrefix)) {
		return nil, errors.New("secretless_system_prefix requires allow_system_robots and a lowercase name ending in a hyphen")
	}
	if base != nil && (cfg.SecretlessPrefix != base.config.SecretlessPrefix ||
		cfg.AllowSystemRobots != base.config.AllowSystemRobots ||
		cfg.SecretlessSystemPrefix != base.config.SecretlessSystemPrefix) {
		return nil, errors.New("robot prefixes and allow_system_robots are controlled by the mounted file")
	}
	v := &Verifier{
		config:        cfg,
		bindings:      make(map[string]binding),
		blockedByID:   make(map[int64]bool),
		locked:        make(map[robotIdentity]bool),
		trusted:       make(map[issuerTrust]binding),
		blockedByName: make(map[string]bool),
		apiTrust:      make(map[apiAudience]issuerTrust),
		apiBindings:   make(map[apiPrincipal][]binding),
	}
	if base != nil {
		// Continue reserving disabled or removed workload audiences. Their
		// credentials must never be retried as human sign-ins.
		v.apiTrust = base.apiTrust
	}
	// Key caches are isolated by trust roots and permitted algorithm.
	type trust struct{ url, ca, algorithm string }
	keys := make(map[trust]*rotatingKeys)
	for i, b := range cfg.Bindings {
		_, taken := v.bindings[b.Username]
		if taken || !usernamePattern.MatchString(b.Username) || !validURL(b.Issuer) || !validURL(b.JWKS) ||
			strings.TrimSpace(b.Subject) == "" || strings.TrimSpace(b.Audience) == "" ||
			b.RobotID <= 0 || strings.TrimSpace(b.RobotName) == "" {
			return nil, fmt.Errorf("binding %d has a duplicate username or invalid required fields", i+1)
		}
		switch b.Level {
		case "", "project":
			// Keep the original default for every pre-existing binding.
		case "system":
			if !cfg.AllowSystemRobots || !b.FederatedOnly || strings.Contains(b.RobotName, "+") {
				return nil, fmt.Errorf("binding %d requires allow_system_robots, federated_only and a full system robot name", i+1)
			}
		default:
			return nil, fmt.Errorf("binding %d requires level project or system", i+1)
		}
		for key, value := range b.Claims {
			if strings.TrimSpace(key) == "" || strings.TrimSpace(value) == "" {
				return nil, fmt.Errorf("binding %d has an empty claim constraint", i+1)
			}
		}
		if b.SigningAlgorithm == "" {
			b.SigningAlgorithm = oidc.RS256
		}
		if b.SigningAlgorithm != oidc.RS256 && b.SigningAlgorithm != oidc.ES256 {
			return nil, fmt.Errorf("binding %d requires RS256 or ES256", i+1)
		}
		if base != nil {
			anchor, ok := base.trusted[b.trust()]
			if !ok {
				return nil, fmt.Errorf("binding %d requires the same issuer, key URL, CA, algorithm and audience as a mounted binding", i+1)
			}
			b.keys = anchor.keys
			b.verifier = anchor.verifier
		} else {
			policy := trust{b.JWKS, b.CABundle, b.SigningAlgorithm}
			if keys[policy] == nil {
				k, err := newKeys(client, b.JWKS, b.CABundle, b.SigningAlgorithm)
				if err != nil {
					return nil, fmt.Errorf("binding %d: %w", i+1, err)
				}
				keys[policy] = k
			}
			b.keys = keys[policy]
			b.verifier = oidc.NewVerifier(b.Issuer, b.keys, &oidc.Config{
				ClientID: b.Audience, SupportedSigningAlgs: []string{b.SigningAlgorithm},
			})

			v.trusted[b.trust()] = b
		}
		if b.APIAccess {
			if !b.FederatedOnly {
				return nil, fmt.Errorf("binding %d requires federated_only for api_access", i+1)
			}
			pair := apiAudience{b.Issuer, b.Audience}
			if trust, mounted := v.apiTrust[pair]; (base != nil && !mounted) || (mounted && trust != b.trust()) {
				return nil, fmt.Errorf("binding %d requires one mounted API trust policy per issuer and audience", i+1)
			}
			if base == nil {
				v.apiTrust[pair] = b.trust()
			}
			id := apiPrincipal{pair, b.Subject}
			v.apiBindings[id] = append(v.apiBindings[id], b)
		}
		v.bindings[b.Username] = b
		if b.FederatedOnly {
			project, name, found := strings.Cut(b.RobotName, "+")
			if b.Level != "system" && (!found || project == "" || name == "") {
				return nil, fmt.Errorf("binding %d requires the full project robot name", i+1)
			}
			v.locked[robotIdentity{b.RobotID, b.RobotName}] = true
			v.blockedByID[b.RobotID] = true
			v.blockedByName[b.RobotName] = true
		}
	}
	return v, nil
}

// Validate only parses the proposed settings. In particular, URLs supplied by
// a browser are never fetched and no proposed policy replaces a mounted one.
func Validate(raw []byte) error {
	_, err := parse(bytes.NewReader(raw), http.DefaultClient)
	return err
}

// Configuration exports this policy without its verifier or runtime cache.
func (v *Verifier) Configuration() json.RawMessage {
	if v == nil {
		return json.RawMessage(`{"bindings":[]}`)
	}
	data, _ := json.Marshal(v.config)
	return data
}

// Verify never selects an issuer or key endpoint from untrusted token data.
// Avoid returning library errors, which can contain credentials or claims.
func (v *Verifier) Verify(ctx context.Context, username, rawJWT string) (Target, bool) {
	if v == nil || ExchangeDisabled(ctx) {
		return Target{}, false
	}
	b, ok := v.bindings[username]
	if !ok || b.Disabled || len(rawJWT) > 16384 || strings.Count(rawJWT, ".") != 2 {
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
	if !b.matchesClaims(claims) {
		return Target{}, false
	}
	return Target{ID: b.RobotID, System: b.Level == "system", Name: b.RobotName, Expiry: token.Expiry}, true
}

func (b binding) matchesClaims(claims map[string]json.RawMessage) bool {
	for name, expected := range b.Claims {
		var value string
		if json.Unmarshal(claims[name], &value) != nil || value != expected {
			return false
		}
	}
	return true
}
