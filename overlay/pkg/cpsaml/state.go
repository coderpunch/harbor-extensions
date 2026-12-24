// SPDX-License-Identifier: Apache-2.0

package cpsaml

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"time"

	"github.com/beego/beego/v2/client/orm"
)

// Only initialized during Core startup. The state is shared by all replicas.
// Store digests of random correlation keys and session nonces, never cookies
// or assertions. Request references contain no identity attributes.
var stateDB *sql.DB

var errState = errors.New("SAML state unavailable or expired")

const (
	stateLock  = "SELECT pg_advisory_xact_lock(6723901, 73533)"
	stateLimit = 4096
)

func initState(ctx context.Context) error {
	db, err := orm.GetDB("default")
	if err != nil || db == nil {
		return errState
	}
	if err := installState(ctx, db); err != nil {
		return err
	}
	stateDB = db
	return nil
}

func installState(ctx context.Context, db *sql.DB) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return errState
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		stateLock,
		`CREATE TABLE IF NOT EXISTS public.cp_saml_requests_v1 (
			key_hash bytea PRIMARY KEY CHECK (octet_length(key_hash) = 32),
			reference text NOT NULL CHECK (octet_length(reference) BETWEEN 1 AND 4096),
			expires_at timestamptz NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS public.cp_saml_sessions_v1 (
			user_id bigint PRIMARY KEY CHECK (user_id > 1),
			nonce_hash bytea NOT NULL CHECK (octet_length(nonce_hash) = 32)
		)`,
	} {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			return errState
		}
	}
	if tx.Commit() != nil {
		return errState
	}
	return nil
}

// Serialize admission separately from the count. READ COMMITTED obtains a
// fresh snapshot after waiting for a competing admission to commit. A full
// table fails closed, without evicting another browser's unexpired request.
func remember(ctx context.Context, key, value string) error {
	if stateDB == nil || len(key) == 0 || len(key) > 512 || len(value) == 0 || len(value) > 4096 {
		return errState
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tx, err := stateDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return errState
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, stateLock); err != nil {
		return errState
	}
	if _, err := tx.ExecContext(ctx, "DELETE FROM public.cp_saml_requests_v1 WHERE expires_at <= statement_timestamp()"); err != nil {
		return errState
	}
	hash := sha256.Sum256([]byte(key))
	res, err := tx.ExecContext(ctx, `
		INSERT INTO public.cp_saml_requests_v1(key_hash,reference,expires_at)
		SELECT $1,$2,statement_timestamp() + interval '5 minutes'
		WHERE (SELECT count(*) FROM public.cp_saml_requests_v1) < $3
		ON CONFLICT DO NOTHING`, hash[:], value, stateLimit)
	if err != nil {
		return errState
	}
	if rows, err := res.RowsAffected(); err != nil || rows != 1 || tx.Commit() != nil {
		return errState
	}
	return nil
}

// DELETE ... RETURNING consumes the entry in one autocommitted statement,
// independent of any later login failure or rollback. PostgreSQL supplies the
// clock for both creation and expiry even if Core hosts disagree. Check the
// deadline in RETURNING so time spent waiting for a row lock also counts.
func consume(ctx context.Context, key string) (string, error) {
	if stateDB == nil || len(key) == 0 || len(key) > 512 {
		return "", errState
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte(key))
	var value string
	var fresh bool
	err := stateDB.QueryRowContext(ctx, `
		DELETE FROM public.cp_saml_requests_v1
		WHERE key_hash=$1
		RETURNING reference, expires_at > clock_timestamp()`, hash[:]).Scan(&value, &fresh)
	if err != nil || !fresh {
		return "", errState
	}
	return value, nil
}

// Successful sign-in supersedes all older SAML sessions for this Harbor
// account. The browser session independently enforces its absolute lifetime.
func setLatest(ctx context.Context, userID int, nonce string) error {
	if stateDB == nil || userID <= 1 || len(nonce) == 0 || len(nonce) > 512 {
		return errState
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte(nonce))
	_, err := stateDB.ExecContext(ctx, `
		INSERT INTO public.cp_saml_sessions_v1(user_id,nonce_hash) VALUES ($1,$2)
		ON CONFLICT (user_id) DO UPDATE SET nonce_hash=EXCLUDED.nonce_hash`, userID, hash[:])
	if err != nil {
		return errState
	}
	return nil
}

func current(ctx context.Context, userID int, nonce string) bool {
	if stateDB == nil || userID <= 1 || len(nonce) == 0 || len(nonce) > 512 {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte(nonce))
	var match bool
	err := stateDB.QueryRowContext(ctx, `
		SELECT nonce_hash=$2 FROM public.cp_saml_sessions_v1 WHERE user_id=$1`, userID, hash[:]).Scan(&match)
	return err == nil && match
}
