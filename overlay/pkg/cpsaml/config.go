// SPDX-License-Identifier: Apache-2.0

// Package cpsaml provides opt-in SAML web login for explicit local Harbor identities.
package cpsaml

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crewjam/saml"
	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/lib/config"
)

const (
	loginPath    = "/c/login/saml"
	metadataPath = "/c/saml/metadata"
	statusPath   = "/c/saml/status"
	acsPath      = "/c/saml/acs"
	configEnv    = "HARBOR_SAML_CONFIG"
	maxSession   = 15 * time.Minute
)

type account struct {
	Subject  string `json:"subject"`
	UserID   int    `json:"user_id"`
	Username string `json:"username"`
}

type group struct {
	Value string `json:"value"`
	ID    int    `json:"group_id"`
	Name  string `json:"group_name"`
}

type settings struct {
	Origin      string    `json:"origin"`
	Issuer      string    `json:"issuer"`
	SSOURL      string    `json:"sso_url"`
	Certificate string    `json:"certificate"`
	Accounts    []account `json:"accounts"`
	Groups      []group   `json:"groups"`
}

type provider struct {
	settings
	sp          saml.ServiceProvider
	fingerprint string
}

var errInvalid = errors.New("invalid SAML configuration or identity")

// Initialize validates trust before enabling the handler. Changes to account or
// group mappings are also checked on each request, including session reuse.
func Initialize(ctx context.Context) error {
	if os.Getenv(configEnv) == "" {
		return nil
	}
	if _, err := load(); err != nil {
		return errInvalid
	}
	return initState(ctx)
}

func smallFile(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errInvalid
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errInvalid
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > limit {
		return nil, errInvalid
	}
	content, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(content)) > limit {
		return nil, errInvalid
	}
	return content, nil
}

func label(s string) bool {
	return s != "" && len(s) <= 512 && utf8.ValidString(s) && s == strings.TrimSpace(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

func httpsURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !u.ForceQuery && u.RawQuery == "" && u.Fragment == "" && !strings.ContainsAny(raw, "#\\ \r\n\t") && u.String() == raw
}

func (s settings) valid() bool {
	if !httpsURL(s.Origin) || !httpsURL(s.SSOURL) || !label(s.Issuer) || len(s.Accounts) == 0 || len(s.Accounts) > 4096 || len(s.Groups) > 64 {
		return false
	}
	origin, _ := url.Parse(s.Origin)
	issuer, err := url.Parse(s.Issuer)
	if origin.Path != "" || err != nil || !issuer.IsAbs() || issuer.User != nil || issuer.Fragment != "" {
		return false
	}
	ids, subjects, users := map[int]bool{}, map[string]bool{}, map[string]bool{}
	for _, a := range s.Accounts {
		if a.UserID <= 2 || !label(a.Username) || !label(a.Subject) || strings.EqualFold(a.Username, "admin") || ids[a.UserID] || subjects[a.Subject] || users[a.Username] {
			return false
		}
		ids[a.UserID], subjects[a.Subject], users[a.Username] = true, true, true
	}
	groups, values := map[int]bool{}, map[string]bool{}
	for _, g := range s.Groups {
		if g.ID < 1 || !label(g.Name) || !label(g.Value) || groups[g.ID] || values[g.Value] {
			return false
		}
		groups[g.ID], values[g.Value] = true, true
	}
	return true
}

func load() (*provider, error) {
	raw, err := smallFile(os.Getenv(configEnv), 1<<20)
	if err != nil || !utf8.Valid(raw) {
		return nil, errInvalid
	}
	var s settings
	if json.Unmarshal(raw, &s, json.RejectUnknownMembers(true)) != nil || !s.valid() {
		return nil, errInvalid
	}
	cert, err := smallFile(s.Certificate, 32768)
	if err != nil {
		return nil, errInvalid
	}
	return s.build(cert, time.Now())
}

func (s settings) build(cert []byte, now time.Time) (*provider, error) {
	block, rest := pem.Decode(cert)
	if block == nil || bytes.Count(cert, []byte("-----BEGIN ")) != 1 || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || !bytes.HasPrefix(bytes.TrimSpace(cert), []byte("-----BEGIN CERTIFICATE-----")) {
		return nil, errInvalid
	}
	c, err := x509.ParseCertificate(block.Bytes)
	if err != nil || now.Before(c.NotBefore) || !now.Before(c.NotAfter) || (c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageDigitalSignature == 0) {
		return nil, errInvalid
	}
	public, ok := c.PublicKey.(*rsa.PublicKey)
	if !ok || public.N.BitLen() < 2048 {
		return nil, errInvalid
	}
	pin := base64.StdEncoding.EncodeToString(c.Raw)
	normalized, err := json.Marshal(s)
	if err != nil {
		return nil, errInvalid
	}
	digest := sha256.Sum256(append(normalized, c.Raw...))
	metadata, _ := url.Parse(s.Origin + metadataPath)
	endpoint, _ := url.Parse(s.Origin + acsPath)
	sp := saml.ServiceProvider{
		EntityID:                         metadata.String(),
		MetadataURL:                      *metadata,
		AcsURL:                           *endpoint,
		IDPMetadata:                      &saml.EntityDescriptor{EntityID: s.Issuer},
		IDPCertificate:                   &pin,
		AuthnNameIDFormat:                saml.PersistentNameIDFormat,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		RejectUnknownConditions:          true,
		RejectCBCEncryption:              true,
		MaxClockSkew:                     30 * time.Second,
		MaxIssueDelay:                    5 * time.Minute,
	}
	return &provider{settings: s, sp: sp, fingerprint: hex.EncodeToString(digest[:])}, nil
}

func active(ctx context.Context, host string) (*provider, error) {
	p, err := load()
	if err != nil || !strings.EqualFold(p.sp.AcsURL.Host, host) {
		return nil, errInvalid
	}
	endpoint, err := config.ExtEndpoint()
	if err != nil || strings.TrimSuffix(endpoint, "/") != p.Origin {
		return nil, errInvalid
	}
	mode, err := config.AuthMode(ctx)
	if err != nil || mode != common.DBAuth {
		return nil, errInvalid
	}
	return p, nil
}
