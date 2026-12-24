// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPolicyPostgreSQL(t *testing.T) {
	db := testPostgres(t)
	ctx := t.Context()
	exec := func(stmt string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	read := func(stmt string) string {
		t.Helper()
		var got string
		if err := db.QueryRowContext(ctx, stmt).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	verify := func(stmt, want string) {
		t.Helper()
		if got := read(stmt); got != want {
			t.Fatalf("%s: got %q, expected %q", stmt, got, want)
		}
	}
	exec(orgFixtures)
	exec(`INSERT INTO project_metadata(project_id,name,value) VALUES
         (7,'auto_scan','false'), (7,'prevent_vul','true'), (7,'severity','medium'),
         (7,'enable_content_trust_cosign',null), (7,'projectScanner','approved'),
         (8,'prevent_vul','false'), (8,'severity','critical'), (8,'auto_sbom_generation','true');
         INSERT INTO cve_allowlist(project_id,items) VALUES(7,'[]')`)
	if err := bootstrap(ctx, db); err != nil {
		t.Fatal(err)
	}
	// Include metadata keys, values, original IDs and creation times in this
	// comparison. Only update_time should advance on a changed native value.
	const snapshot = `SELECT jsonb_agg(to_jsonb(m)-'update_time' ORDER BY m.id)::text FROM project_metadata m
         WHERE project_id IN (7,8) AND name <> 'annotation'`
	before := read(snapshot)
	root := Actor{UserID: 1, Username: "admin", SystemAdmin: true}
	delegate := Actor{UserID: 3, Username: "alice"}
	save := func(a Actor, o Organization) Organization {
		t.Helper()
		v, err := execute(ctx, db, a, &Change{Action: "save", Organization: o})
		if err != nil || !v.PolicySupported || len(v.Organizations) != 1 {
			t.Fatalf("save: %+v %v", v, err)
		}
		return v.Organizations[0]
	}
	policy := Policy{AutoScan: true, AutoSBOM: true, RequireCosign: true, BlockSeverity: "high"}
	initial := Organization{Name: "org", Revision: "0", BudgetGiB: 25, Projects: []Project{{ProjectID: 7, Name: "frontend", QuotaGiB: 10}}, Members: []Member{{3, "alice", "admin"}}, Policy: &policy}
	org := save(root, initial)
	verify("SELECT value FROM project_metadata WHERE project_id=7 AND name='severity'", "medium")
	verify("SELECT value FROM project_metadata WHERE project_id=8 AND name='severity'", "critical")
	verify("SELECT count(*) FROM cp_org_policy_v1", "1")
	if err := bootstrap(ctx, db); err != nil {
		t.Fatal(err)
	}
	org.Projects = append(org.Projects, Project{ProjectID: 8, Name: "backend", QuotaGiB: 10})
	org = save(root, org)
	verify("SELECT count(*) FROM cp_org_policy_v1", "2")
	verify("SELECT value FROM project_metadata WHERE project_id=8 AND name='severity'", "high")
	verify(`SELECT count(*) FROM project_metadata WHERE project_id IN(7,8) AND value='true'
              AND name IN ('auto_scan','auto_sbom_generation','enable_content_trust_cosign','prevent_vul')`, "8")
	// Both a direct SQL edit and changes via independent Harbor APIs hit the
	// same guards. Require a policy check violation, not some fixture error.
	for _, stmt := range []string{
		"UPDATE project_metadata SET value='false' WHERE project_id=7 AND name='auto_scan'",
		"DELETE FROM project_metadata WHERE project_id=7 AND name='auto_sbom_generation'",
		"UPDATE project_metadata SET value='critical' WHERE project_id=7 AND name='severity'",
		"UPDATE project_metadata SET name='alternate' WHERE project_id=7 AND name='prevent_vul'",
		"UPDATE project_metadata SET project_id=9 WHERE project_id=7 AND name='enable_content_trust_cosign'",
		"INSERT INTO project_metadata(project_id,name,value) VALUES (8,'projectScanner','alternate')",
		"UPDATE project_metadata SET value='alternate' WHERE project_id=7 AND name='projectScanner'",
		"INSERT INTO project_metadata(project_id,name,value) VALUES (8,'reuse_sys_cve_allowlist','false')",
		"INSERT INTO cve_allowlist(project_id,items) VALUES (8,'[]')",
		"UPDATE cve_allowlist SET items='[{}]' WHERE project_id=7",
		"UPDATE cve_allowlist SET expires_at=1 WHERE project_id=7",
		"DELETE FROM cve_allowlist WHERE project_id=7",
	} {
		_, err := db.ExecContext(ctx, stmt)
		var guard *pgconn.PgError
		if !errors.As(err, &guard) || guard.Code != "23514" {
			t.Fatalf("expected guard violation: %s: %v", stmt, err)
		}
	}
	// Older Core writers attempting to detach must not strip enforcement.
	if _, err := db.ExecContext(ctx, "DELETE FROM cp_org_projects_v1 WHERE project_id=7"); err == nil {
		t.Fatal("detached a protected project")
	}
	exec("UPDATE project_metadata SET value=value WHERE project_id=7")
	exec("INSERT INTO project_metadata(project_id,name,value) VALUES (7,'annotation','keep'),(9,'auto_scan','false')")
	exec("UPDATE project_metadata SET value='true' WHERE project_id=9 AND name='auto_scan'")
	for _, proposed := range []Policy{{}, {RequireCosign: true}, {BlockSeverity: "low"}} {
		draft := org
		draft.Policy = &proposed
		if _, err := execute(ctx, db, delegate, &Change{Action: "save", Organization: draft}); !errors.Is(err, errForbidden) {
			t.Fatal(proposed, err)
		}
	}
	org.Policy = nil // an older client submits a quota change
	org.Projects[0].QuotaGiB = 9
	org = save(delegate, org)
	if org.Policy == nil || *org.Policy != policy {
		t.Fatal("legacy edit lost policy")
	}
	// A failed membership change restores both protections and rollback data.
	invalid := org
	invalid.Members = []Member{{6, "retired", "admin"}}
	invalid.Policy = &Policy{}
	if _, err := execute(ctx, db, root, &Change{Action: "save", Organization: invalid}); !errors.Is(err, errAccount) {
		t.Fatal(err)
	}
	verify("SELECT count(*) FROM cp_org_policy_v1", "2")
	// Policy replacement restores only fields leaving the protected set.
	org.Policy = &Policy{BlockSeverity: "low"}
	org = save(root, org)
	verify("SELECT count(*) FROM project_metadata WHERE project_id IN (7,8) AND name='severity' AND value='low'", "2")
	verify("SELECT value FROM project_metadata WHERE project_id=7 AND name='auto_scan'", "false")
	verify("SELECT count(*) FROM project_metadata WHERE project_id=7 AND name='enable_content_trust_cosign' AND value IS NULL", "1")
	org.Projects = org.Projects[:1]
	org = save(root, org)
	verify("SELECT count(*) FROM cp_org_policy_v1", "1")
	verify("SELECT value FROM project_metadata WHERE project_id=8 AND name='severity'", "critical")
	verify("SELECT value FROM project_metadata WHERE project_id=8 AND name='prevent_vul'", "false")
	org.Policy = &Policy{}
	org = save(root, org)
	if org.Policy != nil {
		t.Error("cleared policy still active")
	}
	verify(snapshot, before)
	verify("SELECT count(*) FROM cp_org_policy_v1", "0")
	verify("SELECT value FROM project_metadata WHERE project_id=7 AND name='annotation'", "keep")
	exec("UPDATE cve_allowlist SET expires_at=1 WHERE project_id=7")
	exec("DELETE FROM project_metadata WHERE project_id=7 AND name='projectScanner'")
	org.Policy = &Policy{AutoScan: true}
	org = save(root, org)
	verify("SELECT current_state->'policy'->>'auto_scan' FROM cp_org_changes_v1 ORDER BY revision DESC LIMIT 1", "true")
	if _, err := execute(ctx, db, root, &Change{Action: "delete", Organization: Organization{Name: org.Name, Revision: org.Revision}}); err != nil {
		t.Fatal(err)
	}
	verify("SELECT value FROM project_metadata WHERE project_id=7 AND name='auto_scan'", "false")
	verify("SELECT count(*) FROM cp_org_policy_v1", "0")
}
