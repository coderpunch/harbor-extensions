// SPDX-License-Identifier: Apache-2.0

package period

import "github.com/gomodule/redigo/redis"

// Schedule assigns Unix seconds plus a small random offset. Multiple jobs can
// have that score. Match the policy ID and use the exact stored bytes for ZREM.
func removePolicy(conn redis.Conn, key string, score int64, id string) (int64, error) {
	members, err := redis.ByteSlices(conn.Do("ZRANGEBYSCORE", key, score, score))
	if err != nil {
		return 0, err
	}
	for _, raw := range members {
		var p Policy
		if p.DeSerialize(raw) == nil && p.ID == id {
			return redis.Int64(conn.Do("ZREM", key, raw))
		}
	}
	return 0, nil
}
