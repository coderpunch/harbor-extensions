// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestPrincipalValidation(t *testing.T) {
	team := Group{3, "team", 3, "developer"}
	other := Group{4, "other", 1, "none"}
	change := exampleChange()
	change.Organization.Groups = []Group{team, other, {5, "proxy", 2, "limited_guest"}}
	if err := change.validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Group{
		{0, "team", 3, "developer"}, {3, " ", 3, "developer"},
		{3, "team", 0, "developer"}, {3, "team", 4, "developer"},
		{3, "team", 3, "admin"}, {3, "team", 3, "maintainer"},
		{3, "other", 3, "developer"}, {4, "team", 3, "developer"},
	} {
		change.Organization.Groups[0] = bad
		if change.validate() == nil {
			t.Errorf("unexpectedly accepted %+v", bad)
		}
	}
	change.Organization.Groups = make([]Group, 101)
	if change.validate() == nil {
		t.Fatal("accepted an oversized group roster")
	}
	change = Change{Action: "delete", Organization: Organization{Name: "demo", Revision: "2", Groups: []Group{team}}}
	if change.validate() == nil {
		t.Fatal("delete accepted group changes")
	}
}

func TestPrincipalDelegation(t *testing.T) {
	admin := exampleChange().Organization
	on, off := true, false
	admin.Projects[0].AllowProjectRobots = &on
	admin.Groups = []Group{{3, "team", 3, "guest"}, {5, "proxy", 2, "none"}}
	older := exampleChange().Organization
	if !delegatedChange(admin, older) {
		t.Fatal("older delegate editor rejected")
	}
	older.preservePrincipals(&admin)
	if !slices.Equal(older.Groups, admin.Groups) || !older.Projects[0].allowsRobots() || older.Projects[1].allowsRobots() {
		t.Fatal("older editor changed access")
	}
	for _, change := range []func(*Organization){
		func(o *Organization) { o.Groups = []Group{} },
		func(o *Organization) { o.Groups[0].Role = "developer" },
		func(o *Organization) { o.Groups[0].GroupType = 1 },
		func(o *Organization) { o.Groups[0].GroupID = 4 },
		func(o *Organization) { o.Groups[0].GroupName = "new" },
		func(o *Organization) { o.Projects[0].AllowProjectRobots = &off },
		func(o *Organization) { o.Projects[1].AllowProjectRobots = &on },
	} {
		edited := exampleChange().Organization
		edited.Groups = slices.Clone(admin.Groups)
		change(&edited)
		if delegatedChange(admin, edited) {
			t.Errorf("granted a delegate control over %+v", edited)
		}
	}
	// Explicit false and [] release control, even when the project was
	// formerly enabled. The canonical document omits inactive options.
	edited := exampleChange().Organization
	edited.Groups = []Group{}
	edited.Projects[0].AllowProjectRobots = &off
	edited.Projects[1].AllowProjectRobots = nil
	edited.preservePrincipals(&admin)
	b, err := json.Marshal(edited)
	original, _ := json.Marshal(exampleChange().Organization)
	if err != nil || string(b) != string(original) {
		t.Fatalf("unexpected canonical document %s, %v", b, err)
	}
}

func TestPrincipalPostgreSQL(t *testing.T) {
	db := testPostgres(t)
	ctx := t.Context()
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	check := func(q string, n int) {
		t.Helper()
		var got int
		if err := db.QueryRowContext(ctx, q).Scan(&got); err != nil || got != n {
			t.Fatalf("%s: %d, want %d: %v", q, got, n, err)
		}
	}
	block := func(q string) {
		t.Helper()
		_, err := db.ExecContext(ctx, q)
		var guard *pgconn.PgError
		if !errors.As(err, &guard) || guard.Code != "23514" {
			t.Fatalf("expected a guard check failure for %s: %v", q, err)
		}
	}
	root := Actor{UserID: 1, Username: "admin", SystemAdmin: true}
	delegate := Actor{UserID: 3, Username: "alice"}
	save := func(a Actor, o Organization) Organization {
		t.Helper()
		v, err := execute(ctx, db, a, &Change{Action: "save", Organization: o})
		if err != nil || !v.PrincipalsSupported || len(v.Organizations) != 1 {
			t.Fatalf("save: %+v %v", v, err)
		}
		return v.Organizations[0]
	}
	deny := func(a Actor, o Organization, want error) {
		t.Helper()
		if _, err := execute(ctx, db, a, &Change{Action: "save", Organization: o}); !errors.Is(err, want) {
			t.Fatalf("save: want %v, got %v", want, err)
		}
	}

	exec(orgFixtures)
	exec(`INSERT INTO user_group(id,group_name,group_type,ldap_group_dn) VALUES
		(3,'team',3,''),(4,'workers',1,'cn=workers,ou=groups,dc=example,dc=test'),(5,'proxy',2,'');
		INSERT INTO project_member(project_id,entity_id,entity_type,role) VALUES(7,3,'g',3)`)
	if err := bootstrap(ctx, db); err != nil {
		t.Fatal(err)
	}
	on, off := true, false
	initial := Organization{
		Name: "north", Revision: "0", BudgetGiB: 50,
		Projects: []Project{{ProjectID: 7, Name: "frontend", QuotaGiB: 12, AllowProjectRobots: &on},
			{ProjectID: 8, Name: "backend", QuotaGiB: 12}},
		Members: []Member{{3, "alice", "admin"}},
	}
	// Never absorb a grant by accident. A matching native group grant can
	// be adopted, a missing grant created, and an unexpected one must abort.
	deny(root, initial, errProject)
	for _, g := range []Group{{6, "team", 3, "guest"}, {3, "TEAM", 3, "guest"}, {3, "team", 2, "guest"}} {
		initial.Groups = []Group{g}
		deny(root, initial, errGroup)
	}
	initial.Groups = []Group{{3, "team", 3, "developer"}}
	deny(root, initial, errProject)
	check("SELECT count(*) FROM cp_org_changes_v1", 0)
	const existing = "SELECT id FROM project_member WHERE project_id=7 AND entity_type='g' AND entity_id=3"
	var originalID int
	if err := db.QueryRowContext(ctx, existing).Scan(&originalID); err != nil {
		t.Fatal(err)
	}
	initial.Groups = []Group{{3, "team", 3, "guest"}, {4, "workers", 1, "developer"}, {5, "proxy", 2, "none"}}
	org := save(root, initial)
	check(existing, originalID)
	check("SELECT count(*) FROM project_member WHERE entity_type='g' AND entity_id=3 AND role=3", 2)
	check("SELECT count(*) FROM project_member WHERE entity_type='g' AND entity_id=4 AND role=2", 2)
	check("SELECT count(*) FROM project_member WHERE entity_type='g' AND entity_id=5", 0)
	check("SELECT count(*) FROM project_member WHERE project_id IN (7,8) AND entity_type='u' AND entity_id=3 AND role=1", 2)
	check("SELECT count(*) FROM cp_org_robots_v1 WHERE project_id=7", 1)
	check("SELECT count(*) FROM cp_org_groups_v1", 3)
	if err := bootstrap(ctx, db); err != nil {
		t.Fatal(err)
	}
	block("UPDATE user_group SET group_type=1 WHERE id=3")
	block("UPDATE user_group SET ldap_group_dn='cn=other' WHERE id=4")
	block("UPDATE user_group SET group_name='new' WHERE id=4")
	block("DELETE FROM user_group WHERE id=5")
	block("UPDATE cp_orgs_v1 SET budget_gib=60 WHERE name='north'")
	block("DELETE FROM project_member WHERE entity_type='g' AND entity_id=3")
	block("UPDATE project_member SET role=1 WHERE entity_type='g' AND entity_id=4")
	exec("UPDATE user_group SET group_name=group_name WHERE id=3")
	exec("INSERT INTO robot(project_id,name) VALUES(7,'frontend+builder')")
	exec("UPDATE robot SET disabled=true WHERE name='frontend+builder'")
	block("INSERT INTO robot(project_id,name) VALUES(8,'backend+denied')")
	block("UPDATE robot SET project_id=8 WHERE name='frontend+builder'")
	block("UPDATE robot SET project_id=7 WHERE project_id=10")
	block("UPDATE robot SET name='frontend+renamed' WHERE name='frontend+builder'")
	block("UPDATE robot SET visible=false WHERE name='frontend+builder'")
	exec(`INSERT INTO robot(project_id,name,visible,creator_type,creator_ref,description,duration)
		VALUES (7,'frontend+scan',false,'local',0,'for scan',-1)`)
	block("UPDATE robot SET visible=true WHERE name='frontend+scan'")

	org.Groups[0].Role = "developer"
	deny(delegate, org, errForbidden)
	org = save(root, org)
	check(existing, originalID)
	check("SELECT count(*) FROM project_member WHERE entity_type='g' AND entity_id=3 AND role=2", 2)
	// A sparse request updates quotas without granting or revoking any access.
	org.Groups = nil
	org.Projects[0].AllowProjectRobots = nil
	org.Projects[0].QuotaGiB = 10
	org = save(delegate, org)
	if len(org.Groups) != 3 || !org.Projects[0].allowsRobots() {
		t.Fatal("old editor wiped access")
	}
	org.Projects[0].AllowProjectRobots = &off
	deny(delegate, org, errForbidden)
	deny(root, org, errRobots)
	release := org
	release.Projects = org.Projects[1:]
	deny(root, release, errRobots)
	remove := &Change{Action: "delete", Organization: Organization{Name: org.Name, Revision: org.Revision}}
	if _, err := execute(ctx, db, root, remove); !errors.Is(err, errRobots) {
		t.Fatalf("released project with robot: %v", err)
	}
	check("SELECT count(*) FROM cp_org_changes_v1", 3)
	check("SELECT count(*) FROM cp_org_groups_v1", 3)
	exec("DELETE FROM robot WHERE name='frontend+builder'")
	org.Groups[0].Role = "none"
	org = save(root, org)
	check("SELECT count(*) FROM cp_org_robots_v1", 0)
	check("SELECT count(*) FROM project_member WHERE entity_type='g' AND entity_id=3", 0)
	check("SELECT count(*) FROM project_member WHERE project_id IN (7,8) AND entity_type='u' AND entity_id=3", 2)
	block("INSERT INTO robot(project_id,name) VALUES(7,'frontend+builder')")
	org.Groups = []Group{}
	deny(delegate, org, errForbidden)
	org = save(root, org)
	check("SELECT count(*) FROM cp_org_groups_v1", 0)
	check("SELECT count(*) FROM project_member WHERE entity_type='g'", 0)
	exec("UPDATE user_group SET group_name='other' WHERE id=4")

	// Existing visible robots on newly attached projects require review.
	org.Projects = append(org.Projects, Project{ProjectID: 10, Name: "hasrobot", QuotaGiB: 10})
	deny(root, org, errProject)
	org.Projects[2].AllowProjectRobots = &on
	org.Groups = []Group{{5, "proxy", 2, "limited_guest"}}
	org = save(root, org)
	check("SELECT count(*) FROM project_member WHERE entity_type='g' AND entity_id=5 AND role=5", 3)
	exec("DELETE FROM robot WHERE project_id=10")
	org.Projects = org.Projects[1:]
	org = save(root, org)
	check("SELECT count(*) FROM project_member WHERE project_id=7 AND entity_type='g'", 0)
	check("SELECT count(*) FROM project_member WHERE entity_type='g' AND entity_id=5 AND role=5", 2)
	remove.Organization.Revision = org.Revision
	if _, err := execute(ctx, db, root, remove); err != nil {
		t.Fatal(err)
	}
	check("SELECT count(*) FROM cp_org_robots_v1", 0)
	check("SELECT count(*) FROM cp_org_groups_v1", 0)
	check("SELECT count(*) FROM project_member WHERE entity_type='g'", 0)
	check("SELECT count(*) FROM project_member WHERE project_id IN (7,8) AND entity_type='u' AND entity_id=3", 0)
	check("SELECT count(*) FROM user_group", 3)
}
