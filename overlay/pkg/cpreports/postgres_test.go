// SPDX-License-Identifier: Apache-2.0

package cpreports

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Start a throwaway server on a private socket. Never accept an existing
// database URL or credentials. Use the pinned Harbor migration files verbatim.
func scratch(t *testing.T) *sql.DB {
	t.Helper()
	if os.Getenv("HARBOR_REPORTS_TEST_POSTGRES") != "true" {
		t.Skip("set HARBOR_REPORTS_TEST_POSTGRES=true with local PostgreSQL tools")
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

const fixture = `
INSERT INTO project(project_id,owner_id,name,deleted) VALUES
    (41,1,'one',false),(42,1,'two',false),(43,1,'removed',true);
INSERT INTO project_metadata(project_id,name,value) VALUES
    (41,'public','false'),(41,'auto_scan','true'),(41,'prevent_vul','true'),
    (42,'public','true'),(42,'projectScanner','other');
INSERT INTO scanner_registration(uuid,name,url,auth,is_default) VALUES
    ('current','scanner-a','https://scanner-a.invalid','',true),
    ('other','scanner-b','https://scanner-b.invalid','',false);
INSERT INTO artifact(project_id,repository_id,repository_name,type,media_type,manifest_media_type,artifact_type,digest)
    SELECT p,repo,'one/app','IMAGE','config','manifest','config',digest
    FROM (VALUES (41,10,'vulnerable'),(41,10,'clean'),(41,10,'stale'),(41,10,'failed'),
       (41,10,'pending'),(41,10,'missing'),(41,10,'orphan'),(42,11,'vulnerable'),(43,12,'deleted'))
       AS t(p,repo,digest);
UPDATE artifact SET repository_name='two/app' WHERE project_id=42;
INSERT INTO artifact(project_id,repository_id,repository_name,type,media_type,manifest_media_type,artifact_type,digest)
    VALUES (41,10,'one/app','IMAGE','config','application/vnd.oci.image.index.v1+json','config','index'),
           (41,10,'one/app','CHART','config','manifest','config','chart');
INSERT INTO scan_report(uuid,digest,registration_uuid,mime_type,report)
    SELECT digest,digest,'current','application/vnd.security.vulnerability.report; version=1.1',
           '{"severity":"None"}'::json FROM unnest(array['clean','vulnerable','stale','failed','pending','orphan']) digest;
-- The native report must win even when the generic result is newer.
UPDATE scan_report SET mime_type='application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0'
    WHERE uuid='vulnerable';
INSERT INTO scan_report(uuid,digest,registration_uuid,mime_type,report)
    VALUES ('generic','vulnerable','current','application/vnd.security.vulnerability.report; version=1.1',
            '{"severity":"None"}');
UPDATE scan_report SET report='{"severity":"Critical","generated_at":"2026-01-02T00:00:00Z"}',critical_cnt=1,high_cnt=1 WHERE uuid='vulnerable';
UPDATE scan_report SET report='{"severity":"","scanner":{"name":"Trivy"},"generated_at":"2026-01-02T00:00:00Z","vulnerabilities":[]}',
    critical_cnt=0,high_cnt=0,medium_cnt=0,low_cnt=0,none_cnt=0,unknown_cnt=0,fixable_cnt=0 WHERE uuid='clean';
INSERT INTO execution(id,vendor_type,trigger,status,revision) VALUES (77,'IMAGE_SCAN','manual','Success',1);
INSERT INTO task(execution_id,vendor_type,status,status_code,end_time,extra_attrs) VALUES
    (77,'IMAGE_SCAN','Success',1,now(),'{"report_uuids":["failed"]}'),
    (77,'IMAGE_SCAN','Success',1,now(),'{"report_uuids":["clean","vulnerable"]}'),
    (77,'IMAGE_SCAN','Success',1,now()-interval '30 hours','{"report_uuids":["stale"]}'),
    (77,'IMAGE_SCAN','Error',1,now(),'{"report_uuids":["failed"]}'),
    (77,'IMAGE_SCAN','Running',1,NULL,'{"report_uuids":["pending"]}');
INSERT INTO task(execution_id,vendor_type,status,status_code,end_time,extra_attrs) VALUES
    (77,'IMAGE_SCAN','Success',1,now(),'{"report_uuids":["generic"]}');
INSERT INTO vulnerability_record(id,cve_id,registration_uuid,package,package_version,severity,fixed_version) VALUES
    (81,'CVE-a','current','  =pkg','v1','Critical','v3'),
    (82,'CVE-a','current','pkg-2','v2','High',NULL),
    (83,'CVE-b','current','pkg-3','v3','unexpected','');
INSERT INTO report_vulnerability_record(report_uuid,vuln_record_id) VALUES
    ('vulnerable',81),('vulnerable',82),('stale',83),('failed',81),('pending',81),('generic',81);
`

func TestPostgresReport(t *testing.T) {
	db := scratch(t)
	s := &service{db: db, maxAgeHours: 24, slots: make(chan struct{}, 2)}
	old := current
	t.Cleanup(func() { current = old })
	current = s
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	read := func(raw string, export bool) []byte {
		t.Helper()
		f, ok := parse(raw, export, s.organizations)
		if !ok {
			t.Fatal(raw)
		}
		data, err := s.read(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	get := func(raw string) report {
		t.Helper()
		var got report
		if err := json.Unmarshal(read(raw, false), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	initial := get("")
	if initial.Summary.Projects != 1 || initial.Total != 0 || initial.Findings == nil {
		t.Fatalf("empty registry: %+v", initial)
	}
	if _, err := db.Exec(fixture); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{Path, exportPath, exportPath + "?kind=coverage"} {
		w := request("GET", path, admin)
		if w.Code != 200 || w.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
			t.Fatalf("HTTP report failed at %s: %d", path, w.Code)
		}
		if path != Path && !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment;") {
			t.Fatal("missing attachment disposition")
		}
	}
	got := get("")
	want := metrics{Artifacts: 8, Scanned: 3, Stale: 1, Missing: 2, Failed: 2, Pending: 1, Passing: 1, High: 1, Critical: 1, Unknown: 1, Fixable: 1}
	if got.Summary.metrics != want || got.Total != 3 || len(got.Findings) != 3 || len(got.Projects) != 3 || got.Summary.AutoScan != 1 || got.Summary.Prevent != 1 {
		t.Fatalf("registry: %+v", got)
	}
	if p := get("project=42"); p.Summary.Missing != 1 || p.Summary.Private != 0 || p.Total != 0 {
		t.Fatal("nondefault scanner used unrelated result")
	}
	// Trivy emits an empty severity for an empty scan. Check that incomplete
	// evidence or even one linked finding prevents a clean classification.
	for _, update := range []string{
		"UPDATE scan_report SET low_cnt=1 WHERE uuid='clean'",
		"UPDATE scan_report SET low_cnt=NULL WHERE uuid='clean'",
		"INSERT INTO report_vulnerability_record(report_uuid,vuln_record_id) VALUES ('clean',83)",
	} {
		if _, err := db.Exec(update); err != nil {
			t.Fatal(err)
		}
		if m := get("project=41").Summary; m.Passing != 0 || m.Failed != 3 {
			t.Fatal("unverified empty severity counted as clean")
		}
		if _, err := db.Exec("UPDATE scan_report SET low_cnt=0 WHERE uuid='clean'; DELETE FROM report_vulnerability_record WHERE report_uuid='clean'"); err != nil {
			t.Fatal(err)
		}
	}
	s.maxAgeHours = 48
	if relaxed := get("project=41"); relaxed.Summary.Stale != 0 || relaxed.Summary.Passing != 2 {
		t.Fatal("age threshold did not apply to fresh scans")
	}
	s.maxAgeHours = 24
	page := get("project=41&limit=1&offset=1")
	if len(page.Findings) != 1 || !strings.Contains(string(page.Findings[0]), `"severity":"high"`) || page.Total != 3 {
		t.Fatalf("second finding: %+v", page)
	}
	filtered := get("severity=unknown")
	if filtered.Summary.metrics != want || filtered.Total != 1 || len(filtered.Findings) != 1 {
		t.Fatalf("severity filter: %+v", filtered)
	}
	if _, err := db.Exec(`CREATE TABLE public.cp_org_projects_v1(project_id int,organization text,name text);
        INSERT INTO public.cp_org_projects_v1 VALUES (41,'engineering','one'),(42,'engineering','renamed')`); err != nil {
		t.Fatal(err)
	}
	s.organizations = true
	org := get("organization=engineering")
	if len(org.Projects) != 1 || org.Projects[0].ID != 41 || org.Summary.Artifacts != 7 || !org.Organizations {
		t.Fatalf("scope: %+v", org)
	}
	if org.Organization != "engineering" {
		t.Fatal("scope missing in JSON")
	}
	var row map[string]any
	if err := json.Unmarshal(org.Findings[0], &row); err != nil {
		t.Fatal(err)
	}
	if row["scanner_uuid"] != "current" || row["report_uuid"] != "vulnerable" ||
		row["organization"] != "engineering" || row["scan_generated_at"] != "2026-01-02T00:00:00Z" ||
		row["observed_at"] == nil || row["mime_type"] != "application/vnd.scanner.adapter.vuln.report.harbor+json; version=1.0" {
		t.Fatalf("native evidence unavailable: %+v", row)
	}
	selected := selection{41, "engineering", "one/app", "vulnerable"}
	if _, err := s.lookup(ctx, selected); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []selection{{41, "engineering", "one/app", "index"}, {41, "engineering", "one/app", "chart"}, {41, "different", "one/app", "vulnerable"}, {42, "engineering", "two/app", "vulnerable"}, {41, "engineering", "two/app", "vulnerable"}} {
		if _, err := s.lookup(ctx, invalid); !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("invalid scope %+v: %v", invalid, err)
		}
	}
	if get("organization=engineering&project=42").Summary.Projects != 0 {
		t.Fatal("project selection broadened organization scope")
	}
	csvRows := func(raw string) [][]string {
		rs, err := csv.NewReader(strings.NewReader(string(read(raw, true)))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		return rs
	}
	if rows := csvRows("severity=critical"); len(rows) != 2 || rows[1][5] != "'  =pkg" {
		t.Fatalf("finding CSV: %+v", rows)
	}
	if rows := csvRows("kind=coverage&organization=engineering"); len(rows) != 8 || rows[1][4] != "fresh" || rows[1][6] != "false" || rows[1][14] != "current" || rows[1][15] != "vulnerable" || rows[1][19] != "engineering" || rows[2][6] != "true" || rows[4][4] != "failed" {
		t.Fatalf("coverage CSV: %+v", rows)
	}
	// A single linked High must not vouch for missing Critical findings or
	// vice versa. Include mismatches with the correct combined total.
	for _, tc := range []struct {
		name           string
		critical, high any
	}{
		{"missing critical", 2, 1},
		{"missing high", 1, 2},
		{"wrong distribution", 2, 0},
		{"extra critical", 0, 1},
		{"partially populated", nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := db.Exec("UPDATE scan_report SET critical_cnt=$1, high_cnt=$2 WHERE uuid='vulnerable'", tc.critical, tc.high); err != nil {
				t.Fatal(err)
			}
			m := get("project=41").Summary
			if m.Scanned != 2 || m.Failed != 3 || m.Passing != 1 || m.High != 0 || m.Critical != 0 {
				t.Fatalf("inconsistent scan included in summary: %+v", m)
			}
			if rows := csvRows("project=41&kind=coverage"); len(rows) != 8 || rows[1][4] != "failed" || rows[1][5] != "" || rows[1][6] != "false" {
				t.Fatalf("inconsistent scan shown as healthy: %+v", rows)
			}
			if rows := csvRows("project=41"); len(rows) != 2 || rows[1][3] != "stale" {
				t.Fatalf("inconsistent findings exported: %+v", rows)
			}
		})
	}
	for _, tc := range []struct {
		severity string
		missing  int
	}{{" High ", 82}, {"Critical", 81}} {
		if _, err := db.Exec(`UPDATE scan_report SET critical_cnt=NULL,high_cnt=NULL,
            report=json_build_object('severity',$1::text) WHERE uuid='vulnerable'`, tc.severity); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("UPDATE vulnerability_record SET registration_uuid='other' WHERE id=$1", tc.missing); err != nil {
			t.Fatal(err)
		}
		if m := get("project=41").Summary; m.Failed != 3 || m.High != 0 || m.Critical != 0 {
			t.Fatalf("%q summary accepted a finding from a different scanner: %+v", tc.severity, m)
		}
		if _, err := db.Exec("UPDATE vulnerability_record SET registration_uuid='current' WHERE id=$1", tc.missing); err != nil {
			t.Fatal(err)
		}
	}
	if m := get("").Summary.metrics; m != want {
		t.Fatalf("valid legacy report with null counters rejected: %+v", m)
	}
	if _, err := db.Exec("UPDATE scan_report SET high_cnt=2 WHERE digest='clean'"); err != nil {
		t.Fatal(err)
	}
	if invalid := get("project=41"); invalid.Summary.Passing != 0 || invalid.Summary.Failed != 3 {
		t.Fatal("incomplete scan passed")
	}
	if _, err := db.Exec("UPDATE vulnerability_record SET package=repeat('x',65537) WHERE id=81"); err != nil {
		t.Fatal(err)
	}
	if w := request("GET", exportPath, admin); w.Code != 422 || strings.Contains(w.Body.String(), "project_id") {
		t.Fatal("oversized finding was exported")
	}
	if _, err := db.Exec("UPDATE vulnerability_record SET package='pkg' WHERE id=81"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO vulnerability_record(id,cve_id,registration_uuid,package,package_version,severity)
        SELECT 1000+g,'CVE-'||g,'current','pkg','1','Medium' FROM generate_series(1,10001) g;
        INSERT INTO report_vulnerability_record(report_uuid,vuln_record_id)
        SELECT 'vulnerable',1000+g FROM generate_series(1,10001) g`); err != nil {
		t.Fatal(err)
	}
	if w := request("GET", exportPath+"?severity=medium", admin); w.Code != 422 || strings.Contains(w.Body.String(), "project_id") {
		t.Fatal("large export did not fail atomically")
	}
	if last := get("severity=medium&offset=10000"); last.Total != 10001 || len(last.Findings) != 1 {
		t.Fatal("pagination over large result failed")
	}
	if _, err := db.Exec("DELETE FROM report_vulnerability_record WHERE report_uuid='vulnerable' AND vuln_record_id=11001"); err != nil {
		t.Fatal(err)
	}
	if rows := csvRows("organization=engineering&project=41&severity=medium"); len(rows) != exportLimit+1 ||
		rows[exportLimit][4] != "CVE-10000" || rows[exportLimit][15] != "engineering" {
		t.Fatal("scoped export at the limit did not return all findings")
	}
	if _, err := db.Exec(`INSERT INTO project(owner_id,name) SELECT 1, 'bulk-'||g FROM generate_series(1,2001) g
        ON CONFLICT(project_id) DO NOTHING;
        INSERT INTO project(owner_id,name) SELECT 1,'more-'||g FROM generate_series(1,10) g`); err != nil {
		t.Fatal(err)
	}
	for _, export := range []bool{true, false} {
		f, _ := parse("", export, false)
		if _, err := s.read(ctx, f); !errors.Is(err, tooLarge) {
			t.Fatalf("project overflow: %v", err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if w := request("GET", Path, admin); w.Code != 503 || strings.Contains(w.Body.String(), "sql:") {
		t.Fatal("database failure not handled")
	}

}
