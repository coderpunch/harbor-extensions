// SPDX-License-Identifier: Apache-2.0

package period

import (
	"errors"
	"testing"

	"github.com/gomodule/redigo/redis"
	"github.com/stretchr/testify/require"
)

type policyConn struct {
	redis.Conn
	t       *testing.T
	err     error
	removed [][]byte
}

func (c *policyConn) Do(command string, args ...any) (any, error) {
	switch command {
	case "ZRANGEBYSCORE":
		require.Equal(c.t, []any{"key", int64(42), int64(42)}, args)
		return []any{[]byte(`{"id":"unrelated"}`), []byte(`{bad`), []byte(`{"id": "transfer"}`)}, c.err
	case "ZREM":
		require.Equal(c.t, "key", args[0])
		c.removed = append(c.removed, args[1].([]byte))
		return int64(1), nil
	default:
		c.t.Fatalf("unexpected Redis call %s", command)
		return nil, nil
	}
}

func TestRemovePolicyMatchingSharedScore(t *testing.T) {
	c := &policyConn{t: t}
	n, err := removePolicy(c, "key", 42, "transfer")
	require.NoError(t, err)
	require.Equal(t, int64(1), n)
	n, err = removePolicy(c, "key", 42, "missing")
	require.NoError(t, err)
	require.Zero(t, n)
	c.err = errors.New("unavailable")
	_, err = removePolicy(c, "key", 42, "transfer")
	require.ErrorIs(t, err, c.err)
	require.Equal(t, [][]byte{[]byte(`{"id": "transfer"}`)}, c.removed)
}
