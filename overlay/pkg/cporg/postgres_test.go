// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// CP_ORG_TEST_POSTGRES=1 requires initdb and pg_ctl on PATH and a non-root
// caller. Never accept a DSN: all migrations and destructive cases run on a
// fresh server reachable only through a private Unix socket.
func testPostgres(t *testing.T) *sql.DB {
	t.Helper()
	if os.Getenv("CP_ORG_TEST_POSTGRES") != "1" {
		t.Skip("set CP_ORG_TEST_POSTGRES=1 for a disposable PostgreSQL instance")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	t.Cleanup(cancel)
	dir, err := os.MkdirTemp("/tmp", "cporg-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	data := filepath.Join(dir, "data")
	run := func(name string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, name, args...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	run("initdb", "-D", data, "--no-sync", "--no-locale", "--encoding=UTF8", "--username=cporg", "--auth-local=trust", "--auth-host=reject")
	settings := "listen_addresses=''\nunix_socket_directories='" + dir + "'\nport=5432\n"
	if err := os.WriteFile(filepath.Join(data, "postgresql.auto.conf"), []byte(settings), 0600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := os.Stat(filepath.Join(data, "postmaster.pid")); errors.Is(err, os.ErrNotExist) {
			return
		}
		if out, err := exec.Command("pg_ctl", "-D", data, "-m", "immediate", "-t", "20", "-w", "stop").CombinedOutput(); err != nil {
			t.Errorf("pg_ctl stop: %v\n%s", err, out)
		}
	})
	run("pg_ctl", "-D", data, "-l", filepath.Join(dir, "server.log"), "-t", "20", "-w", "start")
	cfg, err := pgx.ParseConfig("host=" + dir + " port=5432 dbname=postgres user=cporg sslmode=disable passfile=/dev/null")
	if err != nil || cfg.Host != dir || len(cfg.Fallbacks) != 0 {
		t.Fatalf("expected a local-only PostgreSQL socket: %v", err)
	}
	cfg.Password = ""
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	migrations, err := filepath.Glob("../../../make/migrations/postgresql/*.up.sql")
	if err != nil || len(migrations) == 0 {
		t.Fatalf("run from Harbor src/pkg/cporg with upstream migrations present: %v", err)
	}
	// The migration runner normally supplies this table before script 0001.
	if _, err := db.ExecContext(ctx, "CREATE TABLE schema_migrations (version bigint PRIMARY KEY, dirty boolean NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	for _, file := range migrations {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, string(body)); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
	}
	return db
}

const orgFixtures = `
INSERT INTO properties(k,v) VALUES ('quota_per_project_enable','true') ON CONFLICT (k) DO UPDATE SET v='true';
INSERT INTO harbor_user(user_id,username,password,realname,deleted) VALUES
 (3,'alice','','Alice',false),(4,'bob','','Bob',false),
 (5,'carol','','Carol',false),(6,'retired','','Retired',true);
INSERT INTO project(project_id,owner_id,name) VALUES
 (7,1,'frontend'),(8,1,'backend'),(9,1,'preexisting'),
 (10,1,'hasrobot'),(11,3,'owner'),(12,1,'proxy');
UPDATE project SET registry_id=1 WHERE project_id=12;
INSERT INTO robot(project_id,name) VALUES (10,'automation');
INSERT INTO project_member(project_id,entity_type,entity_id,role) VALUES
 (7,'u',1,1),(8,'u',1,1),(9,'u',1,1),(9,'u',5,2),
 (10,'u',1,1),(11,'u',3,1),(12,'u',1,1);
INSERT INTO project_metadata(project_id,name,value)
 SELECT project_id,'public','false' FROM project WHERE project_id BETWEEN 7 AND 12;
INSERT INTO quota(reference,reference_id,hard)
 SELECT 'project',project_id::text,'{"storage":-1,"count":-1}'::jsonb
 FROM project WHERE project_id BETWEEN 7 AND 12;
INSERT INTO quota_usage(id,reference,reference_id,used)
 SELECT id, reference, reference_id, '{"storage":2147483648,"count":3}'::jsonb
 FROM quota WHERE reference='project' AND reference_id IN ('7','8','9','10','11','12');`

// Test the native statements both while assigned and after release. A fixture
// error (e.g. a missing column) must never count as a successful guard.
func checkNativeWrites(t *testing.T, db *sql.DB, blocked bool) {
	t.Helper()
	for _, stmt := range []string{
		"UPDATE project SET deleted=true WHERE project_id=7",
		"UPDATE properties SET v='false' WHERE k='quota_per_project_enable'",
		"UPDATE harbor_user SET sysadmin_flag=false WHERE user_id=1",
		"DELETE FROM quota_usage WHERE reference='project' AND reference_id='7'",
		"UPDATE quota_usage SET used='{\"storage\":85899345920}' WHERE reference='project' AND reference_id='7'",
		"UPDATE project_metadata SET value='true' WHERE name='public' AND project_id=7",
		"DELETE FROM project_metadata WHERE name='public' AND project_id=7",
		"INSERT INTO project_member(project_id,entity_type,entity_id,role) VALUES (7,'u',5,1)",
		"UPDATE project_member SET role=2 WHERE project_id=7 AND entity_id=1",
		"DELETE FROM project_member WHERE project_id=7 AND entity_id=1",
		"INSERT INTO robot(project_id,name) VALUES (7,'test-robot')",
		"INSERT INTO robot(project_id,name,visible,creator_type,creator_ref,description,duration) VALUES (7,'lookalike',false,'local',3,'for scan',-1)",
		"UPDATE robot SET visible=true WHERE project_id=7 AND name='frontend+scanner-job'",
		"UPDATE quota SET hard='{\"storage\":-1}' WHERE reference='project' AND reference_id='7'",
		"DELETE FROM quota WHERE reference='project' AND reference_id='7'",
	} {
		tx, err := db.BeginTx(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		result, err := tx.ExecContext(t.Context(), stmt)
		_ = tx.Rollback()
		if (err != nil) != blocked {
			t.Errorf("expected blocked=%v for %q, got %v", blocked, stmt, err)
		} else if blocked {
			var guard *pgconn.PgError
			if !errors.As(err, &guard) || guard.Code != "23514" {
				t.Errorf("expected organization check violation for %q, got %v", stmt, err)
			}
		} else if n, err := result.RowsAffected(); n != 1 || err != nil {
			t.Errorf("expected one affected row for %q, got %d (%v)", stmt, n, err)
		}
	}
}

func TestOrganizationsPostgreSQL(t *testing.T) {
	db := testPostgres(t)
	ctx := t.Context()
	if _, err := db.ExecContext(ctx, orgFixtures); err != nil {
		t.Fatal(err)
	}
	if err := bootstrap(ctx, db); err != nil {
		t.Fatal(err)
	}

	root := Actor{UserID: 1, Username: "admin", SystemAdmin: true}
	alice := Actor{UserID: 3, Username: "alice"}
	bob := Actor{UserID: 4, Username: "bob"}
	must := func(actor Actor, change *Change) View {
		t.Helper()
		view, err := execute(ctx, db, actor, change)
		if err != nil {
			t.Fatalf("unexpected error for %s, change %+v: %v", actor.Username, change, err)
		}
		return view
	}
	deny := func(actor Actor, change *Change, want error) {
		t.Helper()
		if _, err := execute(ctx, db, actor, change); !errors.Is(err, want) {
			t.Fatalf("expected %v for %+v, change %+v, got %v", want, actor, change, err)
		}
	}
	check := func(query string, want int64) {
		t.Helper()
		var got int64
		if err := db.QueryRowContext(ctx, query).Scan(&got); err != nil || got != want {
			t.Fatalf("%q: got %d, want %d, error %v", query, got, want, err)
		}
	}
	north := func(revision string) *Change {
		return &Change{Action: "save", Organization: Organization{
			Name: "north", Revision: revision, BudgetGiB: 100,
			Projects: []Project{{ProjectID: 7, Name: "frontend", QuotaGiB: 60}, {ProjectID: 8, Name: "backend", QuotaGiB: 40}},
			Members:  []Member{{UserID: 3, Username: "alice", Role: "admin"}, {UserID: 4, Username: "bob", Role: "none"}},
		}}
	}
	delegated := func(change *Change) string {
		t.Helper()
		v := must(alice, change)
		if v.SystemAdmin || len(v.Organizations) != 1 || v.Organizations[0].Name != "north" {
			t.Fatalf("delegated view outside scope: %+v", v)
		}
		return v.Organizations[0].Revision
	}
	deny(alice, north("0"), errForbidden)
	for _, bad := range []Project{
		{ProjectID: 8, Name: "not-backend", QuotaGiB: 20},
		{ProjectID: 1, Name: "library", QuotaGiB: 20},
		{ProjectID: 9, Name: "preexisting", QuotaGiB: 20},
		{ProjectID: 10, Name: "hasrobot", QuotaGiB: 20},
		{ProjectID: 11, Name: "owner", QuotaGiB: 20},
		{ProjectID: 12, Name: "proxy", QuotaGiB: 20},
	} {
		c := north("0")
		c.Organization.Projects[1] = bad
		deny(root, c, errProject)
	}
	overBudget := north("0")
	overBudget.Organization.Projects[1].QuotaGiB++
	if _, err := execute(ctx, db, root, overBudget); err == nil {
		t.Fatal("organization budget exceeded")
	}
	underUsage := north("0")
	underUsage.Organization.Projects[1].QuotaGiB = 1
	deny(root, underUsage, errUsage)
	for _, bad := range []Member{
		{UserID: 1, Username: "admin", Role: "guest"},
		{UserID: 4, Username: "carol", Role: "guest"},
		{UserID: 6, Username: "retired", Role: "guest"},
	} {
		c := north("0")
		c.Organization.Members[1] = bad
		deny(root, c, errAccount)
	}
	const storage = "SELECT (hard->>'storage')::bigint FROM quota WHERE reference='project' AND reference_id='7'"
	check(storage, -1)
	check("SELECT count(*) FROM cp_org_changes_v1", 0)
	must(root, north("0"))
	if err := bootstrap(ctx, db); err != nil {
		t.Fatalf("restarting with managed projects: %v", err)
	}
	check(storage, 60*gib)
	check("SELECT (hard->>'count')::int FROM quota WHERE reference='project' AND reference_id='7'", -1)
	check("SELECT count(*) FROM project_member WHERE project_id IN (7,8) AND entity_id=3 AND entity_type='u' AND role=1", 2)
	check("SELECT count(*) FROM project_member WHERE entity_id=4", 0)
	memberGrants := func(userID int) string {
		t.Helper()
		var grants string
		err := db.QueryRowContext(ctx, `SELECT json_agg(json_build_array(project_id,id,creation_time) ORDER BY project_id)::text
			FROM project_member WHERE project_id IN (7,8) AND entity_id=$1 AND entity_type='u'`, userID).Scan(&grants)
		if err != nil {
			t.Fatal(err)
		}
		return grants
	}
	original := memberGrants(3)
	// The scan controller must still be able to create its hidden robot. Leave
	// it in place during the delegated update and verify it cannot be promoted.
	if _, err := db.ExecContext(ctx, `INSERT INTO robot(project_id,name,visible,creator_type,creator_ref,description,duration,expiresat)
		VALUES (7,'frontend+scanner-job',false,'local',0,'for scan',-1,-1)`); err != nil {
		t.Fatalf("scan account: %v", err)
	}
	checkNativeWrites(t, db, true)
	// A reservation within the allocation still succeeds. A later attempted
	// reduction below that reservation must leave both projects unchanged.
	if _, err := db.ExecContext(ctx, `UPDATE quota_usage SET used='{"storage":3221225472}',version=version+1 WHERE reference='project' AND reference_id='8'`); err != nil {
		t.Fatal(err)
	}
	reduce := north(delegated(nil))
	reduce.Organization.Projects[0].QuotaGiB = 80
	reduce.Organization.Projects[1].QuotaGiB = 2
	deny(root, reduce, errUsage)
	check(storage, 60*gib)
	deny(bob, nil, errForbidden)
	deny(Actor{UserID: 4, Username: "alice"}, nil, errForbidden)
	deny(Actor{UserID: 3, Username: "alice", SystemAdmin: true}, nil, errForbidden)
	another := north("0")
	another.Organization.Name = "south"
	deny(root, another, errProject)
	another.Organization.Projects = []Project{}
	another.Organization.Members = []Member{}
	if v := must(root, another); !v.SystemAdmin || len(v.Organizations) != 2 {
		t.Fatalf("unexpected system admin view: %+v", v)
	}
	rev := delegated(nil)
	c := north(rev)
	c.Organization.BudgetGiB++
	deny(alice, c, errForbidden)
	c = north(rev)
	c.Organization.Members[1].Role = "admin"
	deny(alice, c, errForbidden)
	c = north(rev)
	c.Organization.Members[1] = Member{UserID: 5, Username: "carol", Role: "developer"}
	deny(alice, c, errForbidden)
	c = north(rev)
	c.Organization.Projects = c.Organization.Projects[:1]
	deny(alice, c, errForbidden)
	c = north(rev)
	c.Organization.Members[1].Role = "developer"
	c.Organization.Projects[0].QuotaGiB = 50
	c.Organization.Projects[1].QuotaGiB = 50
	next := delegated(c)
	if got := memberGrants(3); got != original {
		t.Fatalf("unchanged admin membership IDs or creation times changed: %s -> %s", original, got)
	}
	check("SELECT count(*) FROM robot WHERE project_id=7 AND name='frontend+scanner-job' AND NOT visible", 1)
	deny(root, north(rev), errConflict)
	deny(bob, north(next), errForbidden)
	check(storage, 50*gib)
	check("SELECT count(*) FROM project_member WHERE entity_id=4 AND entity_type='u' AND role=2", 2)
	check("SELECT count(*) FROM cp_org_changes_v1 WHERE actor_id=3 AND actor='alice' AND organization='north' AND previous IS NOT NULL AND current_state IS NOT NULL", 1)
	if next == rev {
		t.Fatal("revision did not advance")
	}
	remove := &Change{Action: "delete", Organization: Organization{Name: "north", Revision: next}}
	deny(alice, remove, errForbidden)
	must(root, remove)
	deny(alice, nil, errForbidden)
	check(storage, 50*gib)
	check("SELECT count(*) FROM project_member WHERE project_id IN (7,8)", 2)
	check("SELECT count(*) FROM project_member WHERE project_id IN (7,8) AND entity_id=1 AND role=1", 2)
	check("SELECT count(*) FROM cp_org_changes_v1 WHERE organization='north'", 3)
	checkNativeWrites(t, db, false)
	must(root, north("0"))
	if _, err := db.ExecContext(ctx, "DELETE FROM robot WHERE project_id=7 AND name='frontend+scanner-job'"); err != nil {
		t.Fatalf("scan account cleanup: %v", err)
	}
	deny(root, remove, errConflict)
	deny(root, north(rev), errConflict)

	// Two writers reading the same revision cannot silently overwrite one another.
	rev = delegated(nil)
	results := make(chan error, 2)
	start := make(chan struct{})
	for _, role := range []string{"guest", "limited_guest"} {
		change := north(rev)
		change.Organization.Members[1].Role = role
		go func() {
			<-start
			_, err := execute(ctx, db, alice, change)
			results <- err
		}()
	}
	close(start)
	first, second := <-results, <-results
	if !(first == nil && errors.Is(second, errConflict) || second == nil && errors.Is(first, errConflict)) {
		t.Fatalf("expected one successful writer, got %v and %v", first, second)
	}
	check("SELECT count(*) FROM cp_org_changes_v1 WHERE organization='north'", 5)
	check("SELECT count(*) FROM project_member WHERE entity_id=4 AND entity_type='u' AND role IN (3,5)", 2)
	// Changing a non-admin role in place also keeps Harbor's membership IDs.
	bobGrants := memberGrants(4)
	c = north(delegated(nil))
	c.Organization.Members[1].Role = "developer"
	rev = delegated(c)
	check("SELECT count(*) FROM project_member WHERE entity_id=4 AND entity_type='u' AND role=2", 2)
	if got := memberGrants(4); got != bobGrants {
		t.Fatalf("role update replaced native memberships: %s -> %s", bobGrants, got)
	}

	// A delegate may revoke native access while retaining an approved account.
	// Only an administrator may remove it from the approved roster entirely.
	rev = delegated(north(rev))
	check("SELECT count(*) FROM project_member WHERE entity_id=4", 0)
	check("SELECT count(*) FROM cp_org_members_v1 WHERE organization='north' AND user_id=4 AND role='none'", 1)
	c = north(rev)
	c.Organization.Members[1].Role = "guest"
	rev = delegated(c)
	check("SELECT count(*) FROM project_member WHERE entity_id=4 AND role=3", 2)
	c = north(rev)
	c.Organization.Members = c.Organization.Members[:1]
	deny(alice, c, errForbidden)
	must(root, c)
	check("SELECT count(*) FROM project_member WHERE entity_id=4", 0)
	check("SELECT count(*) FROM cp_org_members_v1 WHERE organization='north' AND user_id=4", 0)

	// A released project keeps its owner and quota while continuing projects
	// retain their managed memberships.
	c = north(delegated(nil))
	c.Organization.Projects = c.Organization.Projects[:1]
	c.Organization.Members[1].Role = "limited_guest"
	must(root, c)
	check("SELECT count(*) FROM project_member WHERE project_id=7 AND entity_id=4 AND role=5", 1)
	check("SELECT count(*) FROM project_member WHERE project_id=7 AND entity_id=3 AND role=1", 1)
	check("SELECT count(*) FROM project_member WHERE project_id=8", 1)
	check("SELECT count(*) FROM project_member WHERE project_id=8 AND entity_id=1 AND role=1", 1)
	check("SELECT count(*) FROM cp_org_projects_v1 WHERE project_id=8", 0)
	check("SELECT (hard->>'storage')::bigint FROM quota WHERE reference='project' AND reference_id='8'", 40*gib)
	if _, err := db.ExecContext(ctx, "UPDATE harbor_user SET deleted=true WHERE user_id=3"); err != nil {
		t.Fatal(err)
	}
	deny(alice, nil, errForbidden)
}
