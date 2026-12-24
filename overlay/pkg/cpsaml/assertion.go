// SPDX-License-Identifier: Apache-2.0

package cpsaml

import (
	"bytes"
	"encoding/xml"
	"io"
	"slices"
	"time"

	"github.com/crewjam/saml"
)

const (
	assertionNS = "urn:oasis:names:tc:SAML:2.0:assertion"
	protocolNS  = "urn:oasis:names:tc:SAML:2.0:protocol"
	signatureNS = "http://www.w3.org/2000/09/xmldsig#"
)

// profile limits complexity before handoff to the SAML library. It enforces
// our single, signed, plaintext assertion profile. Never obtain identity,
// audience or group data from this preliminary pass.
func profile(raw []byte) bool {
	d := xml.NewDecoder(bytes.NewReader(raw))
	depth, elements, assertions, signed := 0, 0, 0, 0
	inside := false
	for {
		t, err := d.Token()
		if err == io.EOF {
			return depth == 0 && assertions == 1 && signed == 1
		}
		if err != nil {
			return false
		}
		switch v := t.(type) {
		case xml.Directive:
			return false
		case xml.StartElement:
			depth++
			elements++
			if depth > 32 || elements > 2048 || len(v.Attr) > 64 {
				return false
			}
			if depth == 1 && (elements != 1 || v.Name.Space != protocolNS || v.Name.Local != "Response") {
				return false
			}
			if v.Name.Space == assertionNS {
				switch v.Name.Local {
				case "Assertion":
					assertions++
					if depth != 2 || assertions > 1 {
						return false
					}
					inside = true
				case "EncryptedAssertion", "EncryptedID", "EncryptedAttribute", "Advice":
					return false
				}
			}
			if v.Name.Space == signatureNS {
				switch v.Name.Local {
				case "Signature":
					if depth == 3 && inside {
						signed++
					} else if depth != 2 {
						return false
					}
				case "SignatureMethod", "DigestMethod":
					algorithm := ""
					for _, attr := range v.Attr {
						if attr.Name.Local == "Algorithm" {
							if attr.Name.Space != "" || algorithm != "" {
								return false
							}
							algorithm = attr.Value
						}
					}
					if !permitted(v.Name.Local, algorithm) {
						return false
					}
				}
			}
		case xml.EndElement:
			if depth == 2 {
				inside = false
			}
			depth--
		}
	}
}

func permitted(method, algorithm string) bool {
	const more = "http://www.w3.org/2001/04/xmldsig-more#"
	const enc = "http://www.w3.org/2001/04/xmlenc#"
	switch method {
	case "SignatureMethod":
		return algorithm == more+"rsa-sha256" || algorithm == more+"rsa-sha384" || algorithm == more+"rsa-sha512"
	case "DigestMethod":
		return algorithm == enc+"sha256" || algorithm == more+"sha384" || algorithm == enc+"sha512"
	}
	return false
}

func (p *provider) verify(raw []byte, id string) (grant, error) {
	if id == "" || !profile(raw) {
		return grant{}, errInvalid
	}
	// The library validates XML signatures against the mounted IdP
	// certificate, issuer, audience, request correlation, destination and
	// lifetime. Its errors may contain the assertion. Do not expose them.
	a, err := p.sp.ParseXMLResponse(raw, []string{id}, p.sp.AcsURL)
	if err != nil {
		return grant{}, errInvalid
	}
	return p.authorize(a, id, time.Now())
}

func (p *provider) authorize(a *saml.Assertion, id string, now time.Time) (grant, error) {
	if a == nil || a.Subject == nil || a.Subject.NameID == nil || a.Issuer.Value != p.Issuer ||
		len(a.Subject.SubjectConfirmations) != 1 || a.Conditions == nil || a.ID == "" ||
		!a.Conditions.NotOnOrAfter.After(now) || len(a.Conditions.AudienceRestrictions) == 0 ||
		len(a.AuthnStatements) != 1 {
		return grant{}, errInvalid
	}
	name := a.Subject.NameID
	if name.Format != string(saml.PersistentNameIDFormat) || !label(name.Value) ||
		(name.NameQualifier != "" && name.NameQualifier != p.Issuer) ||
		(name.SPNameQualifier != "" && name.SPNameQualifier != p.sp.EntityID) || name.SPProvidedID != "" {
		return grant{}, errInvalid
	}
	confirm := a.Subject.SubjectConfirmations[0]
	data := confirm.SubjectConfirmationData
	if confirm.Method != "urn:oasis:names:tc:SAML:2.0:cm:bearer" || data == nil || data.InResponseTo != id ||
		data.Recipient != p.sp.AcsURL.String() || !data.NotOnOrAfter.After(now) {
		return grant{}, errInvalid
	}
	for _, r := range a.Conditions.AudienceRestrictions {
		if !slices.ContainsFunc(r.AllAudiences(), func(v saml.Audience) bool { return v.Value == p.sp.EntityID }) {
			return grant{}, errInvalid
		}
	}
	match := slices.IndexFunc(p.Accounts, func(u account) bool { return u.Subject == name.Value })
	if match < 0 {
		return grant{}, errInvalid
	}
	end := now.Add(maxSession)
	auth := a.AuthnStatements[0]
	if auth.AuthnInstant.IsZero() || auth.AuthnInstant.After(now.Add(30*time.Second)) {
		return grant{}, errInvalid
	}
	if until := auth.SessionNotOnOrAfter; until != nil && until.Before(end) {
		end = *until
	}
	if !end.After(now) {
		return grant{}, errInvalid
	}
	g := grant{UserID: p.Accounts[match].UserID, Policy: p.fingerprint, Expires: end.Unix()}
	found := false
	for _, st := range a.AttributeStatements {
		for _, attr := range st.Attributes {
			if attr.Name != "groups" {
				continue
			}
			if found || len(attr.Values) > 512 {
				return grant{}, errInvalid
			}
			found = true
			for _, v := range attr.Values {
				if v.Nil || v.NameID != nil || v.XML != "" || v.Encoding != "" || !label(v.Value) {
					return grant{}, errInvalid
				}
				for _, mapping := range p.Groups {
					if mapping.Value == v.Value && !slices.Contains(g.Groups, mapping.ID) {
						g.Groups = append(g.Groups, mapping.ID)
					}
				}
			}
		}
	}
	return g, nil
}
