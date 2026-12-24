// SPDX-License-Identifier: Apache-2.0

package cpaudit_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/beego/beego/v2/client/orm"
	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common"
	"github.com/goharbor/harbor/src/controller/event"
	"github.com/goharbor/harbor/src/controller/event/handler/auditlog"
	"github.com/goharbor/harbor/src/controller/event/metadata"
	"github.com/goharbor/harbor/src/lib/config"
	"github.com/goharbor/harbor/src/pkg/artifact"
	_ "github.com/goharbor/harbor/src/pkg/config/inmemory"
	"github.com/goharbor/harbor/src/pkg/notification"
	"github.com/goharbor/harbor/src/pkg/notifier"
	notify "github.com/goharbor/harbor/src/server/middleware/notification"
)

// The notifier creates an ORM context even when the audit DB sink is disabled.
// Allow a ping for registration, with no actual database or usable SQL driver.
type noDB struct{ driver.Conn }

func (noDB) Open(string) (driver.Conn, error) { return noDB{}, nil }
func (noDB) Close() error                     { return nil }

// Exercise the real async request → notifier → audit manager → worker path.
// A child process isolates package startup, trust roots and ORM globals.
func TestAsyncAudit(t *testing.T) {
	if os.Getenv("CP_AUDIT_TEST_CHILD") == "1" {
		sql.Register("audit-test", noDB{})
		db, err := sql.Open("audit-test", "")
		require.NoError(t, err)
		defer db.Close()
		require.NoError(t, orm.AddAliasWthDB("default", "sqlite3", db))
		config.InitWithSettings(map[string]any{common.SkipAuditLogDatabase: true})
		require.True(t, config.SkipAuditLogDatabase(t.Context()))
		require.NoError(t, notifier.Subscribe(event.TopicPullArtifact, &auditlog.Handler{}))
		handler := notify.Middleware()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			notification.AddEvent(r.Context(), &metadata.PullArtifactEventMetadata{
				Artifact: &artifact.Artifact{ProjectID: 7, RepositoryName: "demo/example"},
				Operator: "robot$example+test", Tag: "latest",
			})
			w.WriteHeader(200)
		}))
		req := httptest.NewRequest("GET", "/v2/demo/example/manifests/latest", nil)
		req.Header.Set("Authorization", "Bearer synthetic-secret")
		req.Header.Set("User-Agent", "docker/29")
		handler.ServeHTTP(httptest.NewRecorder(), req)
		_, err = io.ReadFull(os.Stdin, make([]byte, 1))
		require.NoError(t, err)
		return
	}
	ack, signal, err := os.Pipe()
	require.NoError(t, err)
	defer ack.Close()
	defer signal.Close()
	var attempts atomic.Int32
	posted := make(chan []byte, 2)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch attempts.Add(1) {
		case 1:
			posted <- b
			w.WriteHeader(http.StatusServiceUnavailable)
		case 2:
			posted <- b
			w.WriteHeader(http.StatusOK)
			_, _ = signal.Write([]byte{1})
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	require.NoError(t, os.WriteFile(dir+"/test.crt", ca, 0600))
	cfg := fmt.Sprintf(`{"otlp_endpoint":"%s/v1/logs","json_stdout":true}`, server.URL)
	require.NoError(t, os.WriteFile(dir+"/config", []byte(cfg), 0600))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestAsyncAudit$")
	cmd.Env = append(os.Environ(), "CP_AUDIT_TEST_CHILD=1", "GDPR_AUDIT_LOGS=false", "SSL_CERT_FILE="+dir+"/test.crt",
		"HARBOR_AUDIT_EXPORT_CONFIG="+dir+"/config")
	cmd.Stdin = ack
	stdout, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s", stdout)
	require.Equal(t, 1, strings.Count(string(stdout), `"harbor_event":"pull_artifact"`))
	require.NotContains(t, string(stdout), "synthetic-secret")
	require.Equal(t, int32(2), attempts.Load())
	require.Len(t, posted, 2)
	payload := string(<-posted)
	require.Equal(t, payload, string(<-posted))
	for _, value := range []string{"pull_artifact", "demo/example:latest", "docker/29", "192.0.2.1"} {
		require.Contains(t, payload, value)
	}
	require.NotContains(t, payload, "synthetic-secret")
}
