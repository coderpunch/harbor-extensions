// SPDX-License-Identifier: Apache-2.0

package cpsaml

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestUnavailableState(t *testing.T) {
	ctx := t.Context()
	if remember(ctx, "a", "b") == nil || setLatest(ctx, 3, "n") == nil || current(ctx, 3, "n") {
		t.Fatal("unconfigured state store accepted a request")
	}
	if v, err := consume(ctx, "a"); err == nil || v != "" {
		t.Fatal("unconfigured store released state")
	}
}

// The opt-in suite creates a temporary server on a private Unix socket only.
// It does not accept a connection URL or use an existing Harbor database.
func statePostgres(t *testing.T) *sql.DB {
	t.Helper()
	if os.Getenv("CP_SAML_TEST_POSTGRES") != "1" {
		t.Skip("set CP_SAML_TEST_POSTGRES=1 with local initdb and pg_ctl")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	dir, err := os.MkdirTemp("/tmp", "cp-saml-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	data := filepath.Join(dir, "data")
	run := func(name string, args ...string) {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	run("initdb", "-D", data, "--no-sync", "--no-locale", "--encoding=UTF8", "--username=cpsaml", "--auth-local=trust", "--auth-host=reject")
	settings := "listen_addresses=''\nunix_socket_directories='" + dir + "'\nport=5432\n"
	if err := os.WriteFile(filepath.Join(data, "postgresql.auto.conf"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := os.Stat(filepath.Join(data, "postmaster.pid")); errors.Is(err, os.ErrNotExist) {
			return
		}
		if out, err := exec.Command("pg_ctl", "-D", data, "-m", "immediate", "-t", "30", "-w", "stop").CombinedOutput(); err != nil {
			t.Errorf("pg_ctl stop: %v\n%s", err, out)
		}
	})
	run("pg_ctl", "-D", data, "-l", filepath.Join(dir, "server.log"), "-t", "30", "-w", "start")
	cfg, err := pgx.ParseConfig("host=" + dir + " port=5432 dbname=postgres user=cpsaml sslmode=disable passfile=/dev/null")
	if err != nil || cfg.Host != dir || len(cfg.Fallbacks) != 0 {
		t.Fatalf("expected a private PostgreSQL socket: %v", err)
	}
	cfg.Password = ""
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	t.Cleanup(func() { db.Close() })
	return db
}

func TestPostgresSAMLState(t *testing.T) {
	db := statePostgres(t)
	ctx := t.Context()
	for range 2 {
		if err := installState(ctx, db); err != nil {
			t.Fatal(err)
		}
	}
	stateDB = db
	t.Cleanup(func() { stateDB = nil })
	if remember(ctx, "", "a") == nil || remember(ctx, "a", "") == nil ||
		remember(ctx, "a", strings.Repeat("X", 4097)) == nil ||
		setLatest(ctx, 1, "nonce") == nil || setLatest(ctx, 3, "") == nil {
		t.Fatal("invalid input accepted")
	}
	if remember(ctx, "browser-a", "request-a") != nil || remember(ctx, "browser-a", "overwritten") == nil {
		t.Fatal("initial request or collision handling failed")
	}
	var validTTL bool
	if err := db.QueryRowContext(ctx, `
		SELECT expires_at BETWEEN statement_timestamp()+interval '4 minutes' AND statement_timestamp()+interval '5 minutes'
		FROM public.cp_saml_requests_v1`).Scan(&validTTL); err != nil || !validTTL {
		t.Fatalf("unexpected lifetime: %v", err)
	}
	if _, err := consume(ctx, "different-browser"); err == nil {
		t.Fatal("unexpected browser accepted")
	}
	countWins := func(work func(int) bool) int {
		ch := make(chan bool, 24)
		for i := range cap(ch) {
			go func() { ch <- work(i) }()
		}
		n := 0
		for range cap(ch) {
			if <-ch {
				n++
			}
		}
		return n
	}
	if n := countWins(func(_ int) bool {
		value, err := consume(ctx, "browser-a")
		if err != nil {
			return false
		}
		if value != "request-a" {
			t.Errorf("request overwritten")
		}
		return true
	}); n != 1 {
		t.Fatalf("expected one successful consumer, got %d", n)
	}
	if err := remember(ctx, "expire", "old"); err != nil {
		t.Fatal(err)
	}
	if err := remember(ctx, "abandoned", "prune"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE public.cp_saml_requests_v1 SET expires_at=statement_timestamp()"); err != nil {
		t.Fatal(err)
	}
	if _, err := consume(ctx, "expire"); err == nil {
		t.Fatal("expired state consumed")
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO public.cp_saml_requests_v1(key_hash,reference,expires_at)
		SELECT sha256(n::text::bytea), 'ref', statement_timestamp()+interval '5 minutes'
		FROM generate_series(1,$1::int) n`, stateLimit-1); err != nil {
		t.Fatal(err)
	}
	if n := countWins(func(i int) bool {
		return remember(ctx, fmt.Sprintf("key-%d", i), "request") == nil
	}); n != 1 {
		t.Fatalf("expected one remaining slot after cleanup, got %d", n)
	}
	if remember(ctx, "overflow", "new") == nil {
		t.Fatal("admitted over capacity")
	}
	if _, err := consume(ctx, "1"); err != nil {
		t.Fatal("live request evicted")
	}
	if err := remember(ctx, "again", "new"); err != nil {
		t.Fatal(err)
	}

	if current(ctx, 3, "first") || setLatest(ctx, 3, "first") != nil || !current(ctx, 3, "first") ||
		current(ctx, 4, "first") || current(ctx, 3, "other") || setLatest(ctx, 4, "other") != nil ||
		setLatest(ctx, 3, "new") != nil || current(ctx, 3, "first") || !current(ctx, 3, "new") || !current(ctx, 4, "other") {
		t.Fatal("session isolation or revocation failed")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if current(canceled, 3, "new") || setLatest(canceled, 3, "replacement") == nil || !current(ctx, 3, "new") {
		t.Fatal("database errors must deny access")
	}
}
