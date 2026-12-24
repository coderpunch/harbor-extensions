// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"context"
	"errors"
	"time"
)

type expiryKey struct{}

// WithExpiry carries the earlier of the workload and robot expiries through
// Harbor's scope checks to the registry token signer.
func WithExpiry(ctx context.Context, expiry time.Time, robotExpiry int64) context.Context {
	if robotExpiry != -1 && robotExpiry < expiry.Unix() {
		expiry = time.Unix(robotExpiry, 0)
	}
	return context.WithValue(ctx, expiryKey{}, expiry)
}

// Lifetime returns whole seconds so exp and expires_in stay consistent.
func Lifetime(ctx context.Context, now time.Time, seconds int) (int, error) {
	expiry, ok := ctx.Value(expiryKey{}).(time.Time)
	if !ok {
		return seconds, nil
	}
	remaining := expiry.Unix() - now.Unix()
	if remaining <= 0 || seconds <= 0 {
		return 0, errors.New("workload credentials expired")
	}
	return min(seconds, int(remaining)), nil
}
