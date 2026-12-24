// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"context"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

type clientKey struct{}
type peer struct {
	IP    string `json:"client_ip,omitempty"`
	Agent string `json:"user_agent,omitempty"`
}

func WithClient(r *http.Request) context.Context {
	if active == nil {
		return r.Context()
	}
	return active.withClient(r)
}

func (e *exporter) withClient(r *http.Request) context.Context {
	return context.WithValue(r.Context(), clientKey{}, peer{
		IP: e.address(r), Agent: clean(r.UserAgent(), 512),
	})
}

func (e *exporter) trusts(ip netip.Addr) bool {
	for _, prefix := range e.trusted {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// A proxy is trusted to append the address of its actual peer. Stop at the
// first untrusted hop, ignoring all client-supplied entries to its left.
func (e *exporter) address(r *http.Request) string {
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	direct := remote.Addr().Unmap()
	if !e.trusts(direct) {
		return direct.String()
	}
	chain := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if len(chain) == 0 || len(chain) > 4096 {
		return direct.String()
	}
	hops := strings.Split(chain, ",")
	for i := len(hops) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil || ip.Zone() != "" {
			return direct.String()
		}
		ip = ip.Unmap()
		if !e.trusts(ip) || i == 0 {
			return ip.String()
		}
	}
	return direct.String()
}

// Only bounded identifiers and user agents are eligible for audit output.
var credential = regexp.MustCompile(`(?i)(\b(basic|bearer)\s+|eyJ[\w-]+\.eyJ|[?&]|(password|token|secret|api[_-]?key)\s*[:=]|://[^/\s]*@)`)

func clean(value string, max int) string {
	if len(value) > max {
		value = value[:max]
	}
	value = strings.Clone(strings.ToValidUTF8(value, ""))
	if credential.MatchString(value) {
		return "[redacted]"
	}
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, value)
}
