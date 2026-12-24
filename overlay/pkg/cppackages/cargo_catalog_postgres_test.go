// SPDX-License-Identifier: Apache-2.0

package cppackages

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
)

// Run only with local PostgreSQL tools as an unprivileged user. Avoid an
// external DSN, inherited connection settings and any TCP listener.
func cargoCatalogDB(t *testing.T) *sql.DB {
	t.Helper()
	if os.Getenv("HARBOR_PACKAGE_TEST_POSTGRES") != "true" {
		t.Skip("set HARBOR_PACKAGE_TEST_POSTGRES=true with PostgreSQL 16 on PATH")
	}
	for _, item := range os.Environ() {
		name, _, _ := strings.Cut(item, "=")
		if strings.HasPrefix(name, "PG") {
			t.Setenv(name, "")
		}
	}
	root, err := os.MkdirTemp("/tmp", "cargo-catalog-")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(root) })
	data := filepath.Join(root, "data")
	run := func(program string, args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		out, err := exec.CommandContext(ctx, program, args...).CombinedOutput()
		require.NoError(t, err, string(out))
	}
	run("initdb", "-D", data, "-U", "catalog", "--no-sync", "--no-locale", "-E", "UTF8", "--auth-local=trust", "--auth-host=reject")
	t.Cleanup(func() {
		if _, err := os.Stat(filepath.Join(data, "postmaster.pid")); err == nil {
			run("pg_ctl", "-D", data, "-m", "immediate", "-w", "stop")
		}
	})
	run("pg_ctl", "-D", data, "-l", filepath.Join(root, "log"), "-o", "-h '' -k "+root, "-w", "start")
	cfg, err := pgx.ParseConfig("host=" + root + " dbname=postgres user=catalog sslmode=disable passfile=/dev/null")
	require.NoError(t, err)
	require.Equal(t, root, cfg.Host)
	require.Empty(t, cfg.Fallbacks)
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	_, err = db.ExecContext(t.Context(), "CREATE TABLE schema_migrations(version bigint PRIMARY KEY, dirty boolean NOT NULL)")
	require.NoError(t, err)
	migrations, err := filepath.Glob("../../../make/migrations/postgresql/*.up.sql")
	require.NoError(t, err)
	require.NotEmpty(t, migrations)
	for _, filename := range migrations {
		body, err := os.ReadFile(filename)
		require.NoError(t, err)
		_, err = db.ExecContext(t.Context(), string(body))
		require.NoError(t, err, filename)
	}
	return db
}

func TestCargoCandidatesPostgres(t *testing.T) {
	db := cargoCatalogDB(t)
	ctx := t.Context()
	_, err := db.ExecContext(ctx, `
		INSERT INTO project(project_id,owner_id,name,deleted) VALUES
		    (41,1,'one',false), (42,1,'two',false);
		INSERT INTO repository(repository_id,project_id,name) VALUES
		    (81,41,'one/cp-packages/cargo'), (82,42,'two/cp-packages/cargo'), (83,41,'one/other');`)
	require.NoError(t, err)
	// Mirror Core's OCI projection, including the current tag's reference to
	// an artifact and the path annotation used by packageEnvelope.
	add := func(repositoryID int, path, tag string) {
		t.Helper()
		digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(path)))
		_, err := db.ExecContext(ctx, `
		    WITH stored AS (
		        INSERT INTO artifact(project_id,repository_id,repository_name,type,
		            media_type,manifest_media_type,artifact_type,digest,annotations)
		        SELECT project_id,repository_id,name,'UNKNOWN',$2,'application/vnd.oci.image.manifest.v1+json',
		            $3,$4,jsonb_build_object($5::text,$6::text) FROM repository WHERE repository_id=$1
		        RETURNING id,repository_id
		    )
		    INSERT INTO tag(repository_id,artifact_id,name)
		    SELECT repository_id,id,$7 FROM stored`, repositoryID, packageConfig, packageArtifact, digest, packagePath, path, tag)
		require.NoError(t, err)
	}
	index := func(name string) string { return ".meta/" + cargoIndexPath(name) }
	for _, path := range []string{
		index("MiXeD"), index("mix_ed"), index("mixAed"), cargoIndexPath("Seeded"),
		index("a"), index("ab"), index("abc"), cargoIndexPath("abc"),
		".meta/zz/zz/wrong", ".meta/mi/xe/Mixed", "crates/mixed/1.0.0/download",
	} {
		add(81, path, objectTag(path))
	}
	add(81, index("wrongtag"), objectTag(index("another")))
	add(82, index("neighbor"), objectTag(index("neighbor")))
	add(83, index("unrelated"), objectTag(index("unrelated")))
	hosted := repository{ID: 41, Project: "one", Storage: "harbor", Format: "cargo", Seed: true}
	cache := hosted
	cache.Seed = false
	cache.Upstream = &upstream{URL: "https://index.example.invalid/"}
	cached := ".meta/" + cache.indexCacheKey(cargoIndexPath("Cached"))
	add(81, cached, objectTag(cached))
	check := func(repo repository, term string, want ...string) {
		t.Helper()
		got, err := repo.cargoCandidates(ctx, db, term)
		require.NoError(t, err)
		require.ElementsMatch(t, want, got)
	}
	check(hosted, "", "a", "ab", "abc", "mixed", "mix_ed", "mixaed", "seeded")
	check(hosted, "ixe", "mixed")
	check(hosted, "_", "mix_ed") // SQL wildcard must be literal.
	check(cache, "", "cached")
	cache.Upstream.authorization = "Bearer changed-scope"
	check(cache, "")
	cache.Upstream = &upstream{URL: "https://other.example.invalid/"}
	check(cache, "")
	stale := hosted
	stale.ID = 42
	check(stale, "")
	stale = hosted
	stale.Project = "two"
	check(stale, "")
	_, err = db.ExecContext(ctx, "DELETE FROM tag WHERE repository_id=81 AND name=$1", objectTag(index("mixed")))
	require.NoError(t, err)
	check(hosted, "ixe")

	// Refuse an oversize result instead of silently truncating the catalog.
	_, err = db.ExecContext(ctx, `
	    WITH items AS (
	        SELECT '.meta/bu/lk/bulk' || n AS path FROM generate_series(1,2048) n
	    ), stored AS (
	        INSERT INTO artifact(project_id,repository_id,repository_name,type,
	            media_type,manifest_media_type,artifact_type,digest,annotations)
	        SELECT 41,81,'one/cp-packages/cargo','UNKNOWN',$1,'application/vnd.oci.image.manifest.v1+json',
	            $2,'sha256:' || encode(sha256(convert_to(path,'utf8')),'hex'),jsonb_build_object($3::text,path)
	        FROM items RETURNING id, digest
	    )
	    INSERT INTO tag(repository_id,artifact_id,name)
	    SELECT 81,id,'m-' || substr(digest,8) FROM stored`, packageConfig, packageArtifact, packagePath)
	require.NoError(t, err)
	names, err := hosted.cargoCandidates(ctx, db, "bulk")
	require.NoError(t, err)
	require.Len(t, names, 2048)
	add(81, index("bulk2049"), objectTag(index("bulk2049")))
	_, err = hosted.cargoCandidates(ctx, db, "bulk")
	require.ErrorIs(t, err, errCargoBroad)
	check(hosted, "bulk2049", "bulk2049")

	_, err = db.ExecContext(ctx, "UPDATE project SET deleted=true WHERE project_id=41")
	require.NoError(t, err)
	check(hosted, "seeded")
}
