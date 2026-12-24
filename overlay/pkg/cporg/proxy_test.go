// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	herr "github.com/goharbor/harbor/src/lib/errors"
	"github.com/goharbor/harbor/src/pkg/project/models"
)

func TestProxyRegistryID(t *testing.T) {
	c := exampleChange()
	for _, id := range []int{0, -1, 1, math.MaxInt32, math.MaxInt32 + 1} {
		c.Organization.Projects[0].ProxyRegistryID = &id
		if valid := c.validate() == nil; valid != (id > 0 && id <= math.MaxInt32) {
			t.Fatalf("validation for ID %d was %v", id, valid)
		}
	}
}

func TestManagedProxyPolicy(t *testing.T) {
	t.Setenv("HARBOR_ORGANIZATIONS", "false")
	if err := Initialize(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{models.ProMetaEnableContentTrust, models.ProMetaEnableContentTrustCosign, models.ProMetaPreventVul} {
		p := &models.Project{RegistryID: 7, Metadata: map[string]string{key: "true"}}
		if LocalProxyOnly(p) {
			t.Fatal("unmanaged proxy changed")
		}
		p.Metadata[proxyMarker] = "7"
		if !LocalProxyOnly(p) {
			t.Fatalf("missed managed policy on %s with the organization API disabled", key)
		}
		p.Metadata[key] = "false"
		p.Metadata[models.ProMetaAutoScan] = "true"
		if LocalProxyOnly(p) {
			t.Fatal("forbade remote reads without a pull restriction")
		}
		p.Metadata[proxyMarker] = "77"
		if !LocalProxyOnly(p) {
			t.Fatal("registry mismatch must not forward")
		}
		p.RegistryID = 0
		if LocalProxyOnly(p) {
			t.Fatal("hosted project treated as proxy")
		}
	}
}

func TestNativeError(t *testing.T) {
	for _, err := range []error{nil, errors.New("organization controls this project"),
		&pgconn.PgError{Code: "23514", ConstraintName: "another_guard"},
		&pgconn.PgError{Code: "23505", ConstraintName: "cp_org_guard_v1"}} {
		if NativeError(err) != err {
			t.Fatalf("unexpected remap of %v", err)
		}
	}
	wrapped := fmt.Errorf("private: %w", &pgconn.PgError{Code: "23514", ConstraintName: "cp_org_guard_v1", Message: "private field"})
	if e := NativeError(wrapped); !herr.IsConflictErr(e) || strings.Contains(e.Error(), "private") {
		t.Fatalf("unsafe response %v", e)
	}
}

func TestProxyPostgreSQL(t *testing.T) {
	db := testPostgres(t)
	ctx := t.Context()
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	count := func(q string, want int) {
		t.Helper()
		var n int
		if err := db.QueryRowContext(ctx, q).Scan(&n); err != nil || n != want {
			t.Fatalf("%s: expected %d, got %d (%v)", q, want, n, err)
		}
	}
	blocked := func(q string) {
		t.Helper()
		_, err := db.ExecContext(ctx, q)
		if !herr.IsConflictErr(NativeError(err)) {
			t.Fatalf("expected a conflict for %s: %v", q, err)
		}
	}
	root := Actor{UserID: 1, Username: "admin", SystemAdmin: true}
	delegate := Actor{UserID: 3, Username: "alice"}
	save := func(a Actor, o Organization) Organization {
		t.Helper()
		v, err := execute(ctx, db, a, &Change{Action: "save", Organization: o})
		if err != nil || !v.ProxySupported || len(v.Organizations) != 1 {
			t.Fatalf("save: %+v %v", v, err)
		}
		return v.Organizations[0]
	}
	deny := func(a Actor, o Organization, want error) {
		t.Helper()
		if _, err := execute(ctx, db, a, &Change{Action: "save", Organization: o}); !errors.Is(err, want) {
			t.Fatalf("expected %v, got %v", want, err)
		}
	}
	exec(orgFixtures)
	if err := bootstrap(ctx, db); err != nil {
		t.Fatal(err)
	}
	reg1, reg2 := 1, 2
	p := Project{ProjectID: 12, Name: "proxy", QuotaGiB: 5, ProxyRegistryID: &reg1}
	o := Organization{Name: "cache", Revision: "0", BudgetGiB: 10, Projects: []Project{p}, Members: []Member{{3, "alice", "admin"}, {4, "bob", "guest"}}, Policy: &Policy{RequireCosign: true}}
	deny(root, o, errProject) // referenced registry does not exist
	exec(`INSERT INTO registry(id,name,type,url) VALUES(1,'upstream','docker-registry','https://up.example.test'),(2,'other','docker-registry','https://other.example.test')`)
	o.Projects[0].ProxyRegistryID = &reg2
	deny(root, o, errProject)
	o.Projects[0] = Project{ProjectID: 7, Name: "frontend", QuotaGiB: 5, ProxyRegistryID: &reg1}
	deny(root, o, errProject)
	o.Projects[0] = p
	exec(`INSERT INTO project_metadata(project_id,name,value) VALUES (12,'proxy_cache_filter_pattern','[')`)
	deny(root, o, errProject)
	exec("UPDATE project_metadata SET value='approved/**' WHERE project_id=12 AND name='proxy_cache_filter_pattern'")
	exec("INSERT INTO project_metadata(project_id,name,value) VALUES (12,'cp_org_proxy_registry_id','unexpected')")
	deny(root, o, errProject)
	exec("DELETE FROM project_metadata WHERE name='cp_org_proxy_registry_id'")
	exec("UPDATE project_metadata SET value='true' WHERE project_id=12 AND name='public'")
	deny(root, o, errProject)
	exec("UPDATE project_metadata SET value='false' WHERE project_id=12 AND name='public'")
	count("SELECT count(*) FROM cp_org_changes_v1", 0)
	o = save(root, o)
	if err := bootstrap(ctx, db); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HARBOR_ORGANIZATIONS", "false")
	if err := Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	count("SELECT count(*) FROM cp_org_proxies_v1 WHERE project_id=12 AND registry_id=1", 1)
	count("SELECT count(*) FROM project_metadata WHERE project_id=12 AND name='cp_org_proxy_registry_id' AND value='1'", 1)
	count("SELECT count(*) FROM project_metadata WHERE project_id=12 AND name='enable_content_trust_cosign' AND value='true'", 1)
	count("SELECT count(*) FROM project_member WHERE project_id=12 AND entity_type='u' AND entity_id=4 AND role=3", 1)
	for _, q := range []string{
		"UPDATE registry SET url='https://new.example.test' WHERE id=1",
		"UPDATE registry SET type='other' WHERE id=1",
		"UPDATE registry SET insecure=true WHERE id=1",
		"UPDATE registry SET ca_certificate='new' WHERE id=1",
		"DELETE FROM registry WHERE id=1",
		"UPDATE project SET registry_id=2 WHERE project_id=12",
		"UPDATE project_metadata SET value='true' WHERE name='public' AND project_id=12",
		"UPDATE project_metadata SET value='' WHERE name='proxy_cache_filter_pattern' AND project_id=12",
		"UPDATE project_metadata SET project_id=7 WHERE name='proxy_cache_filter_pattern' AND project_id=12",
		"DELETE FROM project_metadata WHERE name='cp_org_proxy_registry_id' AND project_id=12",
		"UPDATE project_metadata SET name='other' WHERE name='cp_org_proxy_registry_id' AND project_id=12",
		"INSERT INTO project_metadata(project_id,name,value) VALUES(12,'proxy_cache_filter_kind','regex')",
		"UPDATE project_metadata SET value='false' WHERE name='enable_content_trust_cosign' AND project_id=12",
		"DELETE FROM project_member WHERE project_id=12 AND entity_id=4",
		"INSERT INTO robot(project_id,name) VALUES(12,'unapproved')",
		"UPDATE quota_usage SET used='{\"storage\":5368709121}' WHERE reference='project' AND reference_id='12'",
	} {
		blocked(q)
	}
	exec("UPDATE registry SET url='https://different.example.test' WHERE id=2")
	exec("UPDATE registry SET health='healthy',access_secret='rotated' WHERE id=1")
	if _, err := db.ExecContext(ctx, "DELETE FROM cp_org_projects_v1 WHERE project_id=12"); err == nil {
		t.Fatal("old editor removed guarded project")
	}
	o.Projects[0].ProxyRegistryID = &reg2
	deny(delegate, o, errForbidden)
	deny(root, o, errProject)
	o.Projects[0].ProxyRegistryID = nil
	o.Projects[0].QuotaGiB = 1
	deny(delegate, o, errUsage)
	o.Projects[0].QuotaGiB = 4
	o = save(delegate, o)
	if id := o.Projects[0].ProxyRegistryID; id == nil || *id != reg1 {
		t.Fatal("older editor lost registry binding")
	}
	count("SELECT count(*) FROM quota WHERE reference='project' AND reference_id='12' AND (hard->>'storage')::bigint=4294967296", 1)
	allow := true
	o.Projects[0].AllowProjectRobots = &allow
	o = save(root, o)
	exec("INSERT INTO robot(project_id,name,visible) VALUES(12,'approved',true)")
	del := Change{Action: "delete", Organization: Organization{Name: o.Name, Revision: o.Revision}}
	if _, err := execute(ctx, db, root, &del); !errors.Is(err, errRobots) {
		t.Fatalf("unexpected live robot release: %v", err)
	}
	exec("DELETE FROM robot WHERE project_id=12")
	if _, err := execute(ctx, db, root, &del); err != nil {
		t.Fatal(err)
	}
	count("SELECT count(*) FROM cp_org_proxies_v1", 0)
	count("SELECT count(*) FROM project_metadata WHERE project_id=12 AND name IN ('cp_org_proxy_registry_id','enable_content_trust_cosign')", 0)
	count("SELECT count(*) FROM project_member WHERE project_id=12 AND entity_id<>1", 0)
	exec("UPDATE registry SET insecure=true WHERE id=1")
	exec("DELETE FROM project_metadata WHERE project_id=12 AND name='proxy_cache_filter_pattern'")
}
