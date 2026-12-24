// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
)

var prefixPattern = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*-$`)

// NoSecret is a lock marker, never a password or a password hash. An empty
// field would make Harbor interpret the record as a legacy robot.
const NoSecret = "!federated-only"

// AllowsSystemRobots reports the mounted opt-in independently of any
// temporary exchange pause or the presence of a particular robot binding.
func (v *Verifier) AllowsSystemRobots() bool {
	return v != nil && v.config.AllowSystemRobots
}

// SecretlessCreation is checked with the short account name before Harbor adds
// the project and robot prefixes. Hidden internal accounts are excluded.
func (v *Verifier) SecretlessCreation(visible bool, level, shortName string) bool {
	if !visible || v == nil {
		return false
	}
	switch level {
	case "project":
		return v.config.SecretlessPrefix != "" && strings.HasPrefix(shortName, v.config.SecretlessPrefix)
	case "system":
		return v.AllowsSystemRobots() && v.config.SecretlessSystemPrefix != "" &&
			strings.HasPrefix(shortName, v.config.SecretlessSystemPrefix)
	default:
		return false
	}
}

// StaticBlocked covers both the configured name and the immutable account ID,
// so changes to Harbor's deployment-wide prefix cannot bypass a binding.
// A marker survives config changes and protects against later secret issuance.
func (v *Verifier) StaticBlocked(id int64, name, stored string) bool {
	return stored == NoSecret || v != nil && (v.blockedByID[id] || v.blockedByName[name])
}

type robotIdentity struct {
	id   int64
	name string
}

type policyKey struct{}
type exchangeDisabledKey struct{}

// ForContext returns an immutable per-request snapshot or the mounted defaults.
func ForContext(ctx context.Context) *Verifier {
	if v, ok := ctx.Value(policyKey{}).(*Verifier); ok {
		return v
	}
	return Active()
}

// WithExchangeDisabled pauses JWT exchanges while retaining protected robot
// names, native login and refresh blocks, and secretless account creation.
func WithExchangeDisabled(ctx context.Context) context.Context {
	return context.WithValue(ctx, exchangeDisabledKey{}, true)
}

func ExchangeDisabled(ctx context.Context) bool {
	return ctx.Value(exchangeDisabledKey{}) == true
}

type cachedOverride struct {
	document string
	verifier *Verifier
}

// Keep only the latest compiled override. Hits require no parsing, locks,
// network traffic or allocation of a new TLS client.
type overrideCache struct {
	current atomic.Pointer[cachedOverride]
	mu      sync.Mutex
}

func (base *Verifier) override(raw []byte) (*Verifier, error) {
	if raw == nil {
		return base, nil
	}
	if base == nil {
		return nil, errors.New("mount a workload identity policy before enabling overrides")
	}
	if len(raw) > limit {
		return nil, errors.New("workload identity document exceeds 1 MiB")
	}
	cache := &base.overrides
	if hit := cache.current.Load(); hit != nil && hit.document == string(raw) {
		return hit.verifier, nil
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if hit := cache.current.Load(); hit != nil && hit.document == string(raw) {
		return hit.verifier, nil
	}
	next, err := parsePolicy(bytes.NewReader(raw), nil, base)
	if err != nil {
		return nil, err
	}
	if err := preserveLocks(base, next); err != nil {
		return nil, err
	}
	cache.current.Store(&cachedOverride{string(raw), next})
	return next, nil
}

func preserveLocks(previous, next *Verifier) error {
	if previous == nil || previous == next {
		return nil
	}
	for pair := range previous.locked {
		if next == nil || !next.locked[pair] {
			return errors.New("retain each federated_only robot ID and name together. Set disabled to suspend a binding")
		}
	}
	return nil
}

// ValidateOverride checks a snapshot against the mounted trust policy.
// Use ValidateTransition before committing changes to persisted state.
func ValidateOverride(raw []byte) error {
	_, err := Active().override(raw)
	return err
}

// ValidateTransition prevents a save or reset from reopening a password
// login, including locks introduced by an earlier override. Nil means base.
func ValidateTransition(previous, next []byte) error {
	base := Active()
	before, err := base.override(previous)
	if err != nil {
		return err
	}
	after, err := base.override(next)
	if err != nil {
		return err
	}
	return preserveLocks(before, after)
}

// WithConfig installs the validated snapshot before auth. A failed load must
// stop the request, never silently fall back to the mounted policy.
func WithConfig(ctx context.Context, raw []byte) (context.Context, error) {
	if raw == nil {
		return ctx, nil
	}
	next, err := Active().override(raw)
	if err != nil {
		return ctx, err
	}
	prev := ForContext(ctx)
	if prev != Active() {
		if err := preserveLocks(prev, next); err != nil {
			return ctx, err
		}
	}
	return context.WithValue(ctx, policyKey{}, next), nil
}
