// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/lib/config"
	"github.com/goharbor/harbor/src/pkg/cppackages"
)

type adminActor struct{ adminUser }

func (adminActor) GetUsername() string { return "example-admin" }

// Exercise Core's request middleware, settings transactions and package
// pause together. A child isolates the package configuration loaded at init.
// Always create a fresh database on a private Unix socket.
func TestAdminPostgres(t *testing.T) {
	if os.Getenv("CP_ADMIN_TEST_POSTGRES") == "fixture" {
		testSettingsAPI(t)
		return
	}
	if os.Getenv("CP_ADMIN_TEST_POSTGRES") != "1" {
		t.Skip("set CP_ADMIN_TEST_POSTGRES=1 as an unprivileged user with initdb and pg_ctl")
	}
	dir := t.TempDir()
	auth := filepath.Join(dir, "private-file")
	path := filepath.Join(dir, "routes.json")
	password := "Basic " + base64.StdEncoding.EncodeToString([]byte("robot$demo+fixture:unused"))
	require.NoError(t, os.WriteFile(auth, []byte(password), 0600))
	cfg := fmt.Sprintf(`{"repositories":[{"format":"npm","project":"demo","project_id":1,
        "url":"https://registry.test.invalid/","storage":"harbor","authorization_file":%q,
        "upstream":{"url":"https://upstream.test.invalid/"}}]}`, auth)
	require.NoError(t, os.WriteFile(path, []byte(cfg), 0600))
	cmd := exec.Command(os.Args[0], "-test.run=^TestAdminPostgres$", "-test.v", "-test.timeout=90s")
	cmd.Env = []string{"HOME=" + dir, "PATH=" + os.Getenv("PATH"), "LD_LIBRARY_PATH=" + os.Getenv("LD_LIBRARY_PATH"),
		"CP_ADMIN_TEST_POSTGRES=fixture", "HARBOR_PACKAGE_REPOSITORIES_CONFIG=" + path}
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	require.NoError(t, err)
}

func testSettingsAPI(t *testing.T) {
	ctx := t.Context()
	dir, err := os.MkdirTemp("/tmp", "cpadmin-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	data := filepath.Join(dir, "data")
	run := func(tool string, args ...string) {
		t.Helper()
		cmd := exec.Command(tool, args...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s: %s", tool, out)
	}
	run("initdb", "-D", data, "--no-sync", "--no-locale", "--encoding=UTF8", "--username=postgres", "--auth-local=trust", "--auth-host=reject")
	local := "listen_addresses=''\nunix_socket_directories='" + dir + "'\nport=5432\n"
	require.NoError(t, os.WriteFile(filepath.Join(data, "postgresql.auto.conf"), []byte(local), 0600))
	run("pg_ctl", "-D", data, "-l", filepath.Join(dir, "pg.log"), "-w", "-t", "20", "start")
	t.Cleanup(func() { run("pg_ctl", "-D", data, "-w", "-m", "immediate", "stop") })
	connect := func(user string) *sql.DB {
		cfg, err := pgx.ParseConfig("host=" + dir + " port=5432 dbname=postgres user=" + user + " sslmode=disable passfile=/dev/null")
		require.NoError(t, err)
		require.Equal(t, dir, cfg.Host)
		require.Empty(t, cfg.Fallbacks)
		db := stdlib.OpenDB(*cfg)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	db := connect("postgres")
	active = &repository{db: db}
	defer func() { active = nil }()
	require.NoError(t, active.bootstrap(ctx))
	config.InitWithSettings(map[string]any{common.ReadOnly: false})
	api := Prepare(http.HandlerFunc(ServeHTTP))
	call := func(method, path, body string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if auth {
			req = req.WithContext(security.NewContext(req.Context(), adminActor{adminUser{admin: true}}))
		}
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		api.ServeHTTP(w, req)
		return w
	}
	action := func(raw string) view {
		t.Helper()
		method := "POST"
		if raw == "" {
			method = "GET"
		}
		w := call(method, FeaturesPath, raw, true)
		require.Equal(t, 200, w.Code, w.Body.String())
		require.NotContains(t, w.Body.String(), "test.invalid")
		require.NotContains(t, w.Body.String(), "private-file")
		var doc view
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &doc))
		return doc
	}
	first := action("")
	require.Len(t, first.Routes, 1)
	require.Empty(t, first.History)
	require.NotNil(t, first.History)
	firstRoute := first.Routes[0]
	require.Equal(t, 300, firstRoute.RefreshSeconds)
	require.True(t, firstRoute.Enabled)
	set := action(`{"action":"theme","revision":"1","theme":{"name":"Test","logoDark":"/images/dark.png"}}`)
	require.Equal(t, "Test", set.Theme["name"])
	require.Equal(t, "2", set.Revision)
	require.Len(t, set.History, 1)
	require.Equal(t, "example-admin", set.History[0].Actor)
	require.Equal(t, "theme", set.History[0].Action)
	require.False(t, set.History[0].At.IsZero())
	public := call("GET", PortalPath, "", false)
	require.JSONEq(t, `{"theme":{"name":"Test","logoDark":"/images/dark.png"},"branding":true,"bookmarks":false,"workloadIdentity":false}`, public.Body.String())
	require.Equal(t, 403, call("GET", FeaturesPath, "", false).Code)
	var wait sync.WaitGroup
	results := make(chan int, 2)
	for range 2 {
		wait.Go(func() {
			w := call("POST", FeaturesPath, fmt.Sprintf(`{"action":"route","key":"%s","revision":"2","enabled":false}`, firstRoute.Key), true)
			results <- w.Code
		})
	}
	wait.Wait()
	require.ElementsMatch(t, []int{200, 409}, []int{<-results, <-results})
	check := action("")
	require.False(t, check.Routes[0].Enabled)
	require.Equal(t, "npm/demo=false", check.History[0].Target)
	req := httptest.NewRequest("GET", "/api/cp/v1/pkg/npm/demo/example", nil)
	req.Header.Set("Authorization", "Bearer fake")
	req = req.WithContext(security.NewContext(context.Background(), adminActor{adminUser{admin: true}}))
	w := httptest.NewRecorder()
	Prepare(http.HandlerFunc(cppackages.ServeHTTP)).ServeHTTP(w, req)
	require.Equal(t, 404, w.Code, w.Body.String())
	t.Log("Route pause reaches authenticated package requests. Concurrent saves produced one update and one 409.")
	next := action(fmt.Sprintf(`{"action":"refresh","key":"%s","revision":"3","refreshSeconds":60}`, firstRoute.Key))
	require.False(t, next.Routes[0].Enabled)
	require.Equal(t, 60, next.Routes[0].RefreshSeconds)
	require.Equal(t, "npm/demo=60s", next.History[0].Target)
	active = &repository{db: db}
	require.NoError(t, active.bootstrap(ctx))
	fromDB := action("")
	require.Equal(t, next, fromDB)
	reset := action(`{"action":"theme","revision":"4","theme":{}}`)
	require.Empty(t, reset.Theme)
	require.NotContains(t, call("GET", PortalPath, "", false).Body.String(), "theme")
	require.Len(t, active.history(ctx, "3"), 2)
	t.Log("A second repository read the same settings and history. Public branding reset succeeded.")
	for rev := 5; rev <= 55; rev++ {
		action(fmt.Sprintf(`{"action":"toggle","revision":"%d","key":"bookmarks","enabled":true}`, rev))
	}
	latest := action("")
	require.Len(t, latest.History, 50)
	require.Equal(t, "56", latest.History[0].Revision)
	require.Equal(t, "7", latest.History[49].Revision)
	t.Log("History caps at last 50 committed entries.")
	_, err = db.Exec("CREATE ROLE restricted LOGIN; GRANT SELECT, UPDATE ON public.cp_features_v1 TO restricted; GRANT INSERT ON public.cp_feature_changes_v1 TO restricted")
	require.NoError(t, err)
	role := connect("restricted")
	active = &repository{db: role}
	read := action("")
	require.Nil(t, read.History)
	updated := action(`{"action":"theme","revision":"56","theme":{"name":"Demo"}}`)
	require.Nil(t, updated.History)
	require.Equal(t, "57", updated.Revision)
	require.Equal(t, 1, updated.RouteOverrides)
	restored := action(`{"action":"resetRoutes","revision":"57"}`)
	require.Zero(t, restored.RouteOverrides)
	require.Equal(t, first.Routes, restored.Routes)
	t.Log("Legacy insert-only journal role can still read and write settings.")

	// The read fallback must never allow changes to bypass audit capture.
	_, err = db.Exec("REVOKE INSERT ON public.cp_feature_changes_v1 FROM restricted")
	require.NoError(t, err)
	failed := call("POST", FeaturesPath, `{"action":"theme","revision":"58","theme":{"name":"Unlogged"}}`, true)
	require.Equal(t, http.StatusServiceUnavailable, failed.Code)
	require.Equal(t, restored, action(""))
	t.Log("A missing journal write grant rolled back the entire change.")

	// A delegated update reviewed the robot's previous set of grants. A
	// concurrent native robot update must invalidate that check even if the
	// settings revision hasn't changed.
	_, err = db.Exec("CREATE TABLE robot(id bigint PRIMARY KEY, project_id bigint, visible boolean, disabled boolean); INSERT INTO robot VALUES(14,7,true,false)")
	require.NoError(t, err)
	review := robotReview{projectID: 7, id: 14, alias: "wi-release"}
	require.NoError(t, db.QueryRowContext(ctx, "SELECT xmin::text FROM robot WHERE id=14").Scan(&review.generation))
	verifyReview := func() error {
		tx, err := db.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer tx.Rollback()
		return review.check(ctx, tx)
	}
	require.NoError(t, verifyReview())
	_, err = db.Exec("UPDATE robot SET visible=true WHERE id=14")
	require.NoError(t, err)
	require.ErrorIs(t, verifyReview(), conflict)
	_, err = db.Exec("DELETE FROM robot WHERE id=14")
	require.NoError(t, err)
	require.ErrorIs(t, verifyReview(), conflict)
	t.Log("Changed and deleted project robots both invalidated delegated reviews.")
}
