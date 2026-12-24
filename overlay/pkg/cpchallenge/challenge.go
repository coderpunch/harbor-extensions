// SPDX-License-Identifier: Apache-2.0

// Package cpchallenge decodes registry authentication challenges for Harbor.
// Distribution v3 keeps its HTTP client implementation internal.
package cpchallenge

import (
	"net/http"
	"strings"

	"golang.org/x/net/http/httpguts"
)

// Challenge has case-insensitive scheme and parameter names, stored in lower case.
type Challenge struct {
	Scheme     string
	Parameters map[string]string
}

// ResponseChallenges reads WWW-Authenticate on a registry's 401 response.
// Harbor interprets an empty list as anonymous access. For malformed fields,
// return an unsupported scheme instead of silently choosing another method.
func ResponseChallenges(resp *http.Response) []Challenge {
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		return nil
	}
	var result []Challenge
	for _, field := range resp.Header.Values("WWW-Authenticate") {
		cs, ok := parse(field)
		if !ok {
			return []Challenge{{Scheme: "invalid"}}
		}
		result = append(result, cs...)
	}
	return result
}

func trim(s string) string { return strings.TrimLeft(s, " \t") }

func token(s string) (string, string) {
	i := 0
	for i < len(s) && httpguts.IsTokenRune(rune(s[i])) {
		i++
	}
	return s[:i], s[i:]
}

// Each comma outside a quoted string introduces either a new scheme or
// another parameter. Only the latter has '=' after the next token.
func parse(field string) ([]Challenge, bool) {
	if !httpguts.ValidHeaderFieldValue(field) {
		return nil, false
	}
	var out []Challenge
	for s := trim(field); s != ""; {
		name, tail := token(s)
		if name == "" {
			return nil, false
		}
		s = trim(tail)
		if !strings.HasPrefix(s, "=") {
			out = append(out, Challenge{Scheme: strings.ToLower(name), Parameters: make(map[string]string)})
			if s == "" || s[0] == ',' {
				s = trim(strings.TrimPrefix(s, ","))
				continue
			}
			if len(s) == len(tail) { // scheme and parameters require whitespace
				return nil, false
			}
			name, tail = token(s)
			s = trim(tail)
		}
		if len(out) == 0 || name == "" || !strings.HasPrefix(s, "=") {
			return nil, false
		}
		name = strings.ToLower(name)
		params := out[len(out)-1].Parameters
		if _, duplicate := params[name]; duplicate {
			return nil, false
		}
		value, rest, ok := parameter(trim(s[1:]))
		if !ok {
			return nil, false
		}
		params[name] = value
		s = trim(rest)
		if s != "" {
			if s[0] != ',' {
				return nil, false
			}
			s = trim(s[1:])
		}
	}
	return out, len(out) > 0
}

func parameter(s string) (string, string, bool) {
	if !strings.HasPrefix(s, `"`) {
		value, tail := token(s)
		return value, tail, value != ""
	}
	var decoded strings.Builder
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '"':
			return decoded.String(), s[i+1:], true
		case '\\':
			i++
			if i == len(s) {
				return "", "", false
			}
		}
		decoded.WriteByte(s[i])
	}
	return "", "", false
}
