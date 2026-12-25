// SPDX-License-Identifier: Apache-2.0

package period

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gocraft/work"
	"github.com/gomodule/redigo/redis"

	"github.com/goharbor/harbor/src/jobservice/common/rds"
)

const (
	TransferJobName = "CP_TRANSFER"
	// An incomplete list is never evidence of absence. Reject overflow instead
	// of handing an administrator a misleading partial view.
	maxPolicies = 4096
)

var (
	badPolicies  = errors.New("transfer policy set unavailable or ambiguous")
	policyID     = regexp.MustCompile(`^[0-9a-f]{24}$`)
	transferName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	transferHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// TransferPolicy is a narrow projection for the authenticated Core client.
// Jobservice statistics and the scheduler's source of truth are separate.
type TransferPolicy struct {
	ID          string `json:"id"`
	Profile     string `json:"profile"`
	Fingerprint string `json:"fingerprint"`
	Cron        string `json:"cron"`
}

func (p TransferPolicy) Valid() bool {
	fields := strings.Fields(p.Cron)
	return policyID.MatchString(p.ID) && transferName.MatchString(p.Profile) &&
		transferHash.MatchString(p.Fingerprint) && len(p.Cron) <= 256 &&
		len(fields) == 6 && fields[0] == "0" && strings.Join(fields, " ") == p.Cron
}

func projectTransfer(p *Policy) (TransferPolicy, error) {
	name, _ := p.JobParameters["profile"].(string)
	hash, _ := p.JobParameters["fingerprint"].(string)
	row := TransferPolicy{ID: p.ID, Profile: name, Fingerprint: hash, Cron: p.CronSpec}
	if !row.Valid() || len(p.JobParameters) != 2 || p.WebHookURL != "" || p.Validate() != nil {
		return TransferPolicy{}, badPolicies
	}
	return row, nil
}

type TransferInventory struct {
	Complete bool             `json:"complete"`
	Policies []TransferPolicy `json:"policies"`
}

// Unlike Load, do not skip malformed policies while deciding whether it is
// safe to forget a handle. Check ID collisions across all job types.
func readTransferPolicies(conn redis.Conn, key string) (TransferInventory, int, error) {
	raw, err := redis.ByteSlices(conn.Do("ZRANGE", key, 0, maxPolicies))
	if err != nil || len(raw) > maxPolicies {
		return TransferInventory{}, 0, badPolicies
	}
	rows := []TransferPolicy{}
	seenID := make(map[string]bool)
	seenName := make(map[string]bool)
	for _, data := range raw {
		var p Policy
		if p.DeSerialize(data) != nil || p.ID == "" || p.JobName == "" || seenID[p.ID] {
			return TransferInventory{}, 0, badPolicies
		}
		seenID[p.ID] = true
		if p.JobName != TransferJobName {
			continue
		}
		row, err := projectTransfer(&p)
		if err != nil || seenName[row.Profile] {
			return TransferInventory{}, 0, badPolicies
		}
		seenName[row.Profile] = true
		rows = append(rows, row)
	}
	return TransferInventory{Complete: true, Policies: rows}, len(raw), nil
}

// TransferPolicies is mounted behind the native Jobservice secret authenticator.
type TransferPolicies struct {
	Namespace string
	Pool      *redis.Pool
}

func (t TransferPolicies) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	conn, err := t.Pool.GetContext(req.Context())
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	defer conn.Close()
	rows, _, err := readTransferPolicies(conn, rds.KeyPeriodicPolicy(t.Namespace))
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(rows)
}

// reserveTransfer atomically checks uniqueness across every Jobservice
// replica before any executions are queued. WATCH also covers concurrent
// unscheduling. A competing write aborts this submission without retrying.
func reserveTransfer(conn redis.Conn, key string, score int64, p *Policy) error {
	row, err := projectTransfer(p)
	if err != nil {
		return err
	}
	data, err := p.Serialize()
	if err != nil {
		return err
	}
	if _, err = conn.Do("WATCH", key); err != nil {
		return err
	}
	defer conn.Do("UNWATCH")
	rows, n, err := readTransferPolicies(conn, key)
	if err != nil || n >= maxPolicies {
		return badPolicies
	}
	for _, other := range rows.Policies {
		if row.Profile == other.Profile || row.ID == other.ID {
			return badPolicies
		}
	}
	if err = conn.Send("MULTI"); err != nil {
		return err
	}
	if err = conn.Send("ZADD", key, score, data); err != nil {
		return err
	}
	replies, err := redis.Values(conn.Do("EXEC"))
	if err != nil || len(replies) != 1 || replies[0] != int64(1) {
		return badPolicies
	}
	return nil
}

// ClaimTransfer ignores executions already staged by a removed policy, e.g.
// by another replica that read the old policy just before it was stopped.
// A worker crash after claiming a slot must not replay a remote write.
func ClaimTransfer(namespace string, pool *redis.Pool, j *work.Job) (bool, error) {
	stamp, periodic := j.Args[PeriodicExecutionMark]
	if !periodic {
		return true, nil
	}
	epoch, ok := stamp.(string)
	when, err := strconv.ParseInt(epoch, 10, 64)
	if !ok || err != nil || when < 1 || strconv.FormatInt(when, 10) != epoch {
		return false, badPolicies
	}
	// The claim outlives the allowed delay even with a small clock skew.
	now := time.Now().Unix()
	if when < now-23*3600 || when > now+300 {
		return false, badPolicies
	}
	conn := pool.Get()
	defer conn.Close()
	return claimSlot(conn, namespace, j, epoch)
}

func claimSlot(conn redis.Conn, namespace string, j *work.Job, epoch string) (bool, error) {
	key := rds.KeyPeriodicPolicy(namespace)
	if _, err := conn.Do("WATCH", key); err != nil {
		return false, err
	}
	defer conn.Do("UNWATCH")
	rows, _, err := readTransferPolicies(conn, key)
	if err != nil {
		return false, err
	}
	for _, p := range rows.Policies {
		if p.ID != j.ID || p.Profile != j.Args["profile"] || p.Fingerprint != j.Args["fingerprint"] {
			continue
		}
		if err = conn.Send("MULTI"); err != nil {
			return false, err
		}
		slot := rds.KeyPeriod(namespace) + ":cp-transfer:" + p.ID + ":" + epoch
		if err = conn.Send("SET", slot, "1", "NX", "EX", int64(24*time.Hour/time.Second)); err != nil {
			return false, err
		}
		replies, err := redis.Values(conn.Do("EXEC"))
		if err != nil || len(replies) != 1 {
			return false, badPolicies
		}
		if replies[0] == nil {
			return false, nil
		}
		result, err := redis.String(replies[0], nil)
		return result == "OK", err
	}
	return false, nil
}
