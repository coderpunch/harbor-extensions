// SPDX-License-Identifier: Apache-2.0

package cpsaml

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/crewjam/saml"
)

// Exercise a real POST binding in memory with fresh, ephemeral signing material.
func fixture(t *testing.T) (*provider, *saml.IdentityProvider, []byte) {
	t.Helper()
	s := settings{
		Origin: "https://harbor.example.org:443", Issuer: "https://idp.example.org/realm", SSOURL: "https://idp.example.org/login",
		Accounts: []account{{Subject: "external-23", UserID: 3, Username: "reader"}},
		Groups:   []group{{Value: "signed-readers", ID: 2, Name: "approved-readers"}},
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := url.Parse(s.Issuer)
	idp := &saml.IdentityProvider{Key: key, MetadataURL: *issuer, Certificate: cert, SignatureMethod: "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"}
	pin := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	sp, err := s.build(pin, now)
	if err != nil {
		t.Fatal(err)
	}
	return sp, idp, pin
}

func (p *provider) response(t *testing.T, idp *saml.IdentityProvider, amender func(*saml.Assertion)) ([]byte, string) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	expiry := now.Add(3 * time.Minute)
	meta := p.sp.Metadata()
	desc := meta.SPSSODescriptors[0]
	request, err := p.sp.MakeAuthenticationRequest(p.SSOURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		t.Fatal(err)
	}
	a := &saml.Assertion{
		ID: "id-" + token(), Version: "2.0", IssueInstant: now, Issuer: saml.Issuer{Value: p.Issuer},
		Subject: &saml.Subject{
			NameID: &saml.NameID{Value: "external-23", Format: string(saml.PersistentNameIDFormat)},
			SubjectConfirmations: []saml.SubjectConfirmation{{Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{InResponseTo: request.ID, Recipient: p.sp.AcsURL.String(), NotOnOrAfter: expiry}}},
		},
		Conditions: &saml.Conditions{NotBefore: now.Add(-time.Minute), NotOnOrAfter: expiry,
			AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: p.sp.EntityID}}}},
		AuthnStatements: []saml.AuthnStatement{{AuthnInstant: now, AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"}}}},
		AttributeStatements: []saml.AttributeStatement{{Attributes: []saml.Attribute{
			{Name: "groups", Values: []saml.AttributeValue{{Value: "signed-readers"}, {Value: "not-mapped"}, {Value: "signed-readers"}}},
			{Name: "role", Values: []saml.AttributeValue{{Value: "admin"}}},
		}}},
	}
	if amender != nil {
		amender(a)
	}
	req := saml.IdpAuthnRequest{IDP: idp, Now: now, Request: *request, SPSSODescriptor: &desc, ServiceProviderMetadata: meta, ACSEndpoint: &desc.AssertionConsumerServices[0], Assertion: a}
	form, err := req.PostBinding()
	if err != nil {
		t.Fatal(err)
	}
	xml, err := base64.StdEncoding.DecodeString(form.SAMLResponse)
	if err != nil {
		t.Fatal(err)
	}
	return xml, request.ID
}

func TestSignedAssertion(t *testing.T) {
	p, idp, _ := fixture(t)
	raw, id := p.response(t, idp, nil)
	g, err := p.verify(raw, id)
	if err != nil {
		t.Fatal(err)
	}
	if g.UserID != 3 || !slices.Equal(g.Groups, []int{2}) || g.Policy != p.fingerprint || g.Expires > time.Now().Add(maxSession).Unix() {
		t.Fatal("incorrect session grant")
	}
	if _, err = p.verify(raw, token()); err == nil {
		t.Fatal("accepted unrelated request")
	}
	other, _, _ := fixture(t)
	if _, err = other.verify(raw, id); err == nil {
		t.Fatal("accepted untrusted authority")
	}
	changed := bytes.Replace(raw, []byte("signed-readers"), []byte("other"), 1)
	if bytes.Equal(raw, changed) {
		t.Fatal("fixture has no group")
	}
	if _, err = p.verify(changed, id); err == nil {
		t.Fatal("accepted modified claim")
	}
	idp.ResponseSigning = saml.SignAssertionOnly
	expires := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	raw, id = p.response(t, idp, func(a *saml.Assertion) {
		a.AttributeStatements = nil
		a.AuthnStatements[0].SessionNotOnOrAfter = &expires
	})
	g, err = p.verify(raw, id)
	if err != nil || len(g.Groups) != 0 || g.Expires != expires.Unix() {
		t.Fatal("session deadline or empty membership ignored")
	}
}

func TestPolicyRefusals(t *testing.T) {
	p, idp, _ := fixture(t)
	for name, change := range map[string]func(*saml.Assertion){
		"unapproved": func(a *saml.Assertion) { a.Subject.NameID.Value = "reader" },
		"email":      func(a *saml.Assertion) { a.Subject.NameID.Format = string(saml.EmailAddressNameIDFormat) },
		"qualifier":  func(a *saml.Assertion) { a.Subject.NameID.NameQualifier = "https://different.example.org" },
		"issuer":     func(a *saml.Assertion) { a.Issuer.Value = "https://different.example.org" },
		"audience": func(a *saml.Assertion) {
			a.Conditions.AudienceRestrictions[0].Audience.Value = "https://other.example.org"
		},
		"missing audience": func(a *saml.Assertion) { a.Conditions.AudienceRestrictions = nil },
		"expiry":           func(a *saml.Assertion) { a.Conditions.NotOnOrAfter = time.Now().Add(-time.Minute) },
		"pending":          func(a *saml.Assertion) { a.Conditions.NotBefore = time.Now().Add(2 * time.Minute) },
		"recipient": func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations[0].SubjectConfirmationData.Recipient = "https://other.example.org"
		},
		"response": func(a *saml.Assertion) {
			a.Subject.SubjectConfirmations[0].SubjectConfirmationData.InResponseTo = "different"
		},
		"duplicate groups": func(a *saml.Assertion) {
			a.AttributeStatements = append(a.AttributeStatements, a.AttributeStatements[0])
		},
	} {
		t.Run(name, func(t *testing.T) {
			raw, id := p.response(t, idp, change)
			if _, err := p.verify(raw, id); err != errInvalid {
				t.Fatal("unexpected acceptance or disclosure")
			}
		})
	}
}

func TestEnvelopeConstraints(t *testing.T) {
	p, idp, _ := fixture(t)
	raw, _ := p.response(t, idp, nil)
	if !profile(raw) {
		t.Fatal("valid profile rejected")
	}
	if profile(append([]byte("<!DOCTYPE xml>"), raw...)) || profile(append(raw, raw...)) || profile(nil) || permitted("SignatureMethod", "unknown") || permitted("DigestMethod", "unknown") {
		t.Fatal("unexpected profile acceptance")
	}
}
