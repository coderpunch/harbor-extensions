// SPDX-License-Identifier: Apache-2.0

package workloadidentity

import (
	"testing"
	"time"
)

func TestRegistryLifetime(t *testing.T) {
	now := time.Unix(1000, 850000000)
	for _, tc := range []struct {
		name            string
		robot, workload int64
		want            int
	}{
		{"unrelated login", -1, 0, 1800}, {"workload", -1, 1300, 300}, {"robot", 1020, 1300, 20},
		{"harbor cap", -1, 4600, 1800}, {"expired before signing", 1000, 1300, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.workload != 0 {
				ctx = WithExpiry(ctx, time.Unix(tc.workload, 0), tc.robot)
			}
			got, err := Lifetime(ctx, now, 1800)
			if got != tc.want || (err != nil) != (tc.want == 0) {
				t.Fatalf("got %d, %v, want %d", got, err, tc.want)
			}
		})
	}
}
