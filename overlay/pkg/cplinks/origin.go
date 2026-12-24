// SPDX-License-Identifier: Apache-2.0

package cplinks

import "context"

type originKey struct{}

// Origin returns the requested project for a linked read, or "" for local requests.
func Origin(ctx context.Context) string {
	name, _ := ctx.Value(originKey{}).(string)
	return name
}

// WithOrigin preserves the caller's original project when applying pull policies.
func WithOrigin(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, originKey{}, name)
}
