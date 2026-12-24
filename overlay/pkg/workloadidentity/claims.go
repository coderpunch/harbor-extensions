// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
)

// Existing policies can have literal names containing '/', '~' or dots.
// Only an explicit opt-in gives a leading slash JSON Pointer semantics.
func (b binding) claimPointer(name string) jsontext.Pointer {
	if b.ClaimPaths && strings.HasPrefix(name, "/") {
		return jsontext.Pointer(name)
	}
	return jsontext.Pointer("").AppendToken(name)
}

func (b binding) validateClaims() error {
	for _, rules := range []map[string]string{b.IssuerClaims, b.Claims} {
		for name, expected := range rules {
			if strings.TrimSpace(name) == "" || strings.TrimSpace(expected) == "" {
				return errors.New("has an empty claim constraint")
			}
			if !b.claimPointer(name).IsValid() {
				return errors.New("has an invalid claim path")
			}
		}
	}
	return nil
}

func (b binding) matchesClaims(claims map[string]json.RawMessage) bool {
	decoded := make(map[string]any)
	// Check the two sets independently. A binding cannot overwrite a rule
	// inherited from its issuer, even when they constrain the same claim.
	for _, rules := range []map[string]string{b.IssuerClaims, b.Claims} {
		for name, expected := range rules {
			value := claimValue(claims, decoded, b.claimPointer(name))
			if !claimMatches(value, expected, b.ClaimPaths) {
				return false
			}
		}
	}
	return true
}

func claimValue(claims map[string]json.RawMessage, decoded map[string]any, pointer jsontext.Pointer) any {
	if !pointer.IsValid() {
		return nil
	}
	var value any = claims
	for part := range pointer.Tokens() {
		switch object := value.(type) {
		case map[string]json.RawMessage:
			// Decode each referenced top-level claim at most once. The v2 decoder
			// rejects duplicate object names and malformed UTF-8 at every depth.
			if _, ok := decoded[part]; !ok {
				var root any
				if jsonv2.Unmarshal(object[part], &root) != nil {
					return nil
				}
				decoded[part] = root
			}
			value = decoded[part]
		case map[string]any:
			value = object[part]
		default:
			// Only object members may be traversed. Never rely on array order.
			return nil
		}
	}
	return value
}

func claimMatches(value any, expected string, arrays bool) bool {
	if text, ok := value.(string); ok {
		return text == expected
	}
	values, ok := value.([]any)
	if !ok || !arrays {
		return false
	}
	found := false
	for _, entry := range values {
		text, ok := entry.(string)
		if !ok {
			return false
		}
		found = found || text == expected
	}
	return found
}
