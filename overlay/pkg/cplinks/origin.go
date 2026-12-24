// SPDX-License-Identifier: Apache-2.0

package cplinks

import (
	"context"
	"slices"
)

type originKey struct{}

// Origin returns the requested project for a linked read, or "" for local requests.
func Origin(ctx context.Context) string {
	names, _ := ctx.Value(originKey{}).([]string)
	if len(names) > 0 {
		return names[0]
	}
	return ""
}

// Origins lists the projects whose policies precede the destination's policy.
func Origins(ctx context.Context) []string {
	names, _ := ctx.Value(originKey{}).([]string)
	return slices.Clone(names)
}

// WithOrigin preserves the authorized path for downstream pull policies.
func WithOrigin(ctx context.Context, names ...string) context.Context {
	return context.WithValue(ctx, originKey{}, slices.Clone(names))
}
