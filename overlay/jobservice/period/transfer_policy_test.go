// SPDX-License-Identifier: Apache-2.0

package period

import (
	"strings"
	"testing"

	"github.com/gocraft/work"
	"github.com/gomodule/redigo/redis"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/jobservice/common/rds"
)

type transaction struct {
	redis.Conn
	t       *testing.T
	rows    []any
	exec    any
	watched bool
	writes  []string
}

func (c *transaction) Do(command string, args ...any) (any, error) {
	switch command {
	case "WATCH":
		require.False(c.t, c.watched)
		c.watched = true
	case "UNWATCH":
		require.True(c.t, c.watched)
		c.watched = false
	case "ZRANGE":
		require.True(c.t, c.watched)
		require.Equal(c.t, []any{rds.KeyPeriodicPolicy("ns"), 0, maxPolicies}, args)
		return c.rows, nil
	case "EXEC":
		require.True(c.t, c.watched)
		return c.exec, nil
	default:
		c.t.Fatalf("unexpected Redis call %s", command)
	}
	return "OK", nil
}

func (c *transaction) Send(command string, args ...any) error {
	require.True(c.t, c.watched)
	c.writes = append(c.writes, command)
	if command == "SET" {
		require.Equal(c.t, []any{rds.KeyPeriod("ns") + ":cp-transfer:" + strings.Repeat("a", 24) + ":1234",
			"1", "NX", "EX", int64(86400)}, args)
	}
	return nil
}

func transferPolicy(id string) *Policy {
	return &Policy{ID: strings.Repeat(id, 24), JobName: TransferJobName, CronSpec: "0 30 2 * * *",
		JobParameters: map[string]any{"profile": "archive", "fingerprint": strings.Repeat("b", 64)}}
}

func TestTransferReservation(t *testing.T) {
	p := transferPolicy("a")
	other, err := transferPolicy("c").Serialize()
	require.NoError(t, err)
	for _, tc := range []struct {
		name           string
		rows           []any
		exec           any
		write, success bool
	}{
		{"new", nil, []any{int64(1)}, true, true},
		{"changed-during-watch", nil, nil, true, false},
		{"already-stored", nil, []any{int64(0)}, true, false},
		{"profile-busy", []any{other}, nil, false, false},
		{"ambiguous", []any{other, other}, nil, false, false},
		{"malformed", []any{[]byte("{")}, nil, false, false},
		{"oversized", make([]any, maxPolicies+1), nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &transaction{t: t, rows: tc.rows, exec: tc.exec}
			err := reserveTransfer(c, rds.KeyPeriodicPolicy("ns"), 42, p)
			require.Equal(t, tc.success, err == nil)
			require.False(t, c.watched)
			if tc.write {
				require.Equal(t, []string{"MULTI", "ZADD"}, c.writes)
			} else {
				require.Empty(t, c.writes)
			}
		})
	}
}

func TestFenceStagedAndDuplicateExecutions(t *testing.T) {
	p := transferPolicy("a")
	member, err := p.Serialize()
	require.NoError(t, err)
	current := []any{member}
	j := &work.Job{ID: p.ID, Args: p.JobParameters}
	for _, tc := range []struct {
		name          string
		rows          []any
		exec          any
		allow, failed bool
	}{
		{"removed-after-staging", nil, nil, false, false},
		{"removed-during-watch", current, nil, false, true},
		{"first", current, []any{"OK"}, true, false},
		{"already-claimed", current, []any{nil}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &transaction{t: t, rows: tc.rows, exec: tc.exec}
			allow, err := claimSlot(c, "ns", j, "1234")
			require.Equal(t, tc.allow, allow)
			require.Equal(t, tc.failed, err != nil)
			require.False(t, c.watched)
			if tc.rows == nil {
				require.Empty(t, c.writes)
			} else {
				require.Equal(t, []string{"MULTI", "SET"}, c.writes)
			}
		})
	}
	// Manual jobs do not require a schedule.
	ok, err := ClaimTransfer("ns", nil, j)
	require.NoError(t, err)
	require.True(t, ok)
	for _, stamp := range []any{"", "garbage", "001", "1", float64(1)} {
		j.Args[PeriodicExecutionMark] = stamp
		ok, err := ClaimTransfer("ns", nil, j)
		require.ErrorIs(t, err, badPolicies)
		require.False(t, ok)
	}
}
