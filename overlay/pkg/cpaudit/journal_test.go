// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	collector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

func TestDurableConfig(t *testing.T) {
	t.Setenv("GDPR_AUDIT_LOGS", "false")
	for _, c := range []string{
		`{"durable_otlp":true,"otlp_endpoint":"https://example.invalid"}`,
		`{"durable_otlp":true,"json_stdout":true,"pseudonymize":true}`,
		`{"json_stdout":true,"events":["update_feature"]}`,
		`{"durable_otlp":true,"otlp_endpoint":"https://example.invalid","pseudonymize":true,"events":["unknown"]}`,
	} {
		_, err := load(file(t, c))
		require.Error(t, err)
	}
	e, err := load(file(t, `{"durable_otlp":true,"otlp_endpoint":"https://example.invalid","pseudonymize":true,"events":["update_feature","update_organization"]}`))
	require.NoError(t, err)
	require.Nil(t, e.otlp)
	require.NotNil(t, e.client)
	old := active
	t.Cleanup(func() { active = old })
	active = e
	require.Error(t, Initialize(t.Context(), true))
}

func TestDurableIdentity(t *testing.T) {
	id := &identity{stream: strings.Repeat("a", 32), sequence: 42, source: 13, observed: time.Now(), action: "toggle", scope: strings.Repeat("c", 64)}
	records := []record{{Time: time.Now(), Event: "update_feature", Operation: "update", ResourceType: "feature", Successful: true, journal: id}}
	body, err := marshal(records)
	require.NoError(t, err)
	retry, err := marshal(records)
	require.NoError(t, err)
	require.Equal(t, body, retry)
	var decoded collector.ExportLogsServiceRequest
	require.NoError(t, proto.Unmarshal(body, &decoded))
	log := decoded.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	require.Equal(t, uint64(id.observed.UnixNano()), log.ObservedTimeUnixNano)
	attrs := map[string]any{}
	for _, entry := range log.Attributes {
		if n := entry.Value.GetIntValue(); n > 0 {
			attrs[entry.Key] = n
		} else {
			attrs[entry.Key] = entry.Value.GetStringValue()
		}
	}
	require.Equal(t, id.stream, attrs["harbor.audit.stream_id"])
	require.Equal(t, id.sequence, attrs["harbor.audit.sequence"])
	require.Equal(t, id.source, attrs["harbor.audit.source_id"])
	require.Equal(t, id.action, attrs["harbor.audit.action"])
	require.Equal(t, id.scope, attrs["harbor.audit.scope_hash"])
}

// Start a throwaway server on a private socket. Never accept an existing
// database URL or credentials. Use the pinned Harbor migration files verbatim.
func journalDB(t *testing.T) *sql.DB {
	t.Helper()
	if os.Getenv("HARBOR_AUDIT_TEST_POSTGRES") != "true" {
		t.Skip("set HARBOR_AUDIT_TEST_POSTGRES=true with local PostgreSQL tools")
	}
	for _, pair := range os.Environ() {
		k, _, _ := strings.Cut(pair, "=")
		if strings.HasPrefix(k, "PG") {
			t.Setenv(k, "")
		}
	}
	paths, err := filepath.Glob("../../../make/migrations/postgresql/*.up.sql")
	if err != nil || len(paths) == 0 {
		t.Fatalf("missing Harbor SQL migrations: %v", err)
	}
	dir := t.TempDir()
	if !regexp.MustCompile("^[a-zA-Z0-9_./-]+$").MatchString(dir) || !filepath.IsAbs(dir) {
		t.Fatal("need a plain local temporary directory")
	}
	data := filepath.Join(dir, "data")
	run := func(name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", name, err, out)
		}
	}
	run("initdb", "-D", data, "-U", "cp_trial", "-A", "trust", "--no-sync", "--locale=C", "-E", "UTF8")
	run("pg_ctl", "-D", data, "-l", filepath.Join(dir, "log"), "-o", "-h '' -k "+dir+" -c timezone=UTC", "-w", "start")
	t.Cleanup(func() { run("pg_ctl", "-D", data, "-w", "-m", "immediate", "stop") })
	cfg, err := pgx.ParseConfig("host=" + dir + " dbname=postgres user=cp_trial sslmode=disable password=unused")
	if err != nil || cfg.Host != dir || len(cfg.Fallbacks) > 0 {
		t.Fatalf("invalid local test connection: %v", err)
	}
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = db.Close() })
	if _, err := db.Exec("CREATE TABLE schema_migrations(version bigint PRIMARY KEY, dirty boolean NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = db.Exec(string(b)); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
	return db
}

func TestJournalPostgres(t *testing.T) {
	db := journalDB(t)
	ctx := t.Context()
	exec := func(q string) {
		t.Helper()
		_, err := db.ExecContext(ctx, q)
		require.NoError(t, err)
	}
	read := func(q string) string {
		t.Helper()
		var s string
		require.NoError(t, db.QueryRowContext(ctx, q).Scan(&s))
		return s
	}
	exec(`CREATE TABLE cp_feature_changes_v1(revision bigint,actor text,operation text,target text,changed_at timestamptz DEFAULT now());
          CREATE TABLE cp_org_changes_v1(revision bigint,actor text,action text,organization text,created_at timestamptz DEFAULT now())`)
	settings := `{"durable_otlp":true,"pseudonymize":true,"otlp_endpoint":"https://one.invalid","events":["update_feature","update_organization","pull_artifact"]}`
	open := func() (*exporter, *journal) {
		out, err := load(file(t, settings))
		require.NoError(t, err)
		j, err := out.install(ctx, db)
		require.NoError(t, err)
		return out, j
	}
	e, j := open()
	exec(`BEGIN;
          INSERT INTO cp_org_changes_v1 VALUES(11,'hidden','save','secret');
          INSERT INTO cp_feature_changes_v1 VALUES(1,'hidden','toggle','secret');
          ROLLBACK;
          INSERT INTO audit_log_ext(operation,resource_type) VALUES('login','user');
          INSERT INTO cp_feature_changes_v1 VALUES(2,'hidden','toggle','secret');
          INSERT INTO cp_org_changes_v1 VALUES(12,'hidden','delete','secret');
          INSERT INTO audit_log_ext(operation,resource_type,username,resource) VALUES('pull','artifact','hidden','secret')`)
	require.Equal(t, "3", read("SELECT tail FROM cp_audit_stream_v1"))
	require.Equal(t, "1:2,2:12", read("SELECT string_agg(seq||':'||source_id,',' ORDER BY seq) FROM cp_audit_journal_v1 WHERE action<>''"))
	require.Equal(t, "0", read("SELECT count(*) FROM cp_audit_journal_v1 r WHERE row_to_json(r)::text ~ 'hidden|secret'"))
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte("hidden"))), read("SELECT actor_hash FROM cp_audit_journal_v1 WHERE seq=1"))
	for _, s := range []string{strings.Replace(settings, "one.invalid", "two.invalid", 1), strings.Replace(settings, "pull_artifact", "login_user", 1)} {
		wrong, err := load(file(t, s))
		require.NoError(t, err)
		_, err = wrong.install(ctx, db)
		require.Error(t, err)
	}
	const cursor = "SELECT ack||':'||blocked FROM cp_audit_cursor_v1"
	step := func(j *journal) {
		t.Helper()
		_, err := j.step(ctx)
		require.NoError(t, err)
	}
	second, other := open()
	require.Equal(t, j.stream, other.stream)
	var sent []byte
	e.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		var err error
		sent, err = io.ReadAll(r.Body)
		require.NoError(t, err)
		// Another replica may check for work, but cannot dispatch this batch.
		step(other)
		return answer(503, nil), nil
	})
	second.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		t.Fatal("second sender did not honor cursor or retry deadline")
		return nil, nil
	})
	step(j)
	require.Equal(t, "0:", read(cursor))
	step(other)
	require.NotEmpty(t, sent)
	require.NotContains(t, string(sent), "hidden")
	require.NotContains(t, string(sent), "secret")
	exec("UPDATE cp_audit_cursor_v1 SET retry_at=now()")
	second.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Equal(t, sent, raw)
		response := answer(200, result(1))
		response.Header.Set("Content-Type", "application/x-protobuf")
		return response, nil
	})
	step(other)
	require.Equal(t, "0:rejected", read(cursor))
	step(j)
	require.Equal(t, uint64(1), e.blocked.Load())
	for _, media := range []string{"", "text/plain"} {
		exec("UPDATE cp_audit_cursor_v1 SET blocked=''")
		e.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			response := answer(200, nil)
			if media != "" {
				response.Header.Set("Content-Type", media)
			}
			return response, nil
		})
		step(j)
		require.Equal(t, "0:rejected", read(cursor))
	}
	exec("UPDATE cp_audit_cursor_v1 SET blocked=''")
	e.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		raw, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		require.Equal(t, sent, raw)
		response := answer(200, nil)
		response.Header.Set("Content-Type", "application/x-protobuf")
		return response, nil
	})
	step(j)
	require.Equal(t, "3:", read(cursor))
	require.Equal(t, uint64(3), e.delivered.Load())
	// A known missing pending record must halt recovery. Never skip over it.
	exec("UPDATE cp_audit_cursor_v1 SET ack=0; DELETE FROM cp_audit_journal_v1 WHERE seq=2")
	step(other)
	require.Equal(t, "0:gap", read(cursor))
	require.Equal(t, uint64(1), second.gap.Load())
	// The archive operation moves all three tables to a private schema.
	// Old Core senders must never deliver new rows under the old identity.
	exec(`CREATE SCHEMA retired;
          ALTER TABLE public.cp_audit_journal_v1 SET SCHEMA retired;
          ALTER TABLE public.cp_audit_cursor_v1 SET SCHEMA retired;
          ALTER TABLE public.cp_audit_stream_v1 SET SCHEMA retired`)
	_, fresh := open()
	require.NotEqual(t, j.stream, fresh.stream)
	exec("INSERT INTO cp_feature_changes_v1 VALUES(3,'hidden','toggle','secret')")
	require.Equal(t, "1", read("SELECT seq FROM cp_audit_journal_v1"))
	require.Equal(t, j.stream, read("SELECT stream_id FROM retired.cp_audit_stream_v1"))
	_, err := j.step(ctx)
	require.Error(t, err)
	require.Equal(t, "0:", read(cursor))
}
