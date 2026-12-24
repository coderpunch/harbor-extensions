//go:build integration

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

// Exercise the prepared Harbor tree's real asynchronous pull notifier and
// OTLP exporter. Nothing in the bridge imports the Harbor server module.
func TestLocalAuditSNS(t *testing.T) {
	core := os.Getenv("HARBOR_TEST_AUDIT_BINARY")
	if core == "" || os.Getenv("HARBOR_TEST_SNS_PORT") == "" {
		t.Skip("launch through live_local/sns.py --audit-test")
	}
	if !filepath.IsAbs(core) {
		t.Fatal("supply an absolute cpaudit.test path")
	}
	t.Run("default", func(t *testing.T) { checkAuditSNS(t, core, "audit-events", false) })
	t.Run("pseudonymized", func(t *testing.T) { checkAuditSNS(t, core, "audit-gdpr", true) })
}

func checkAuditSNS(t *testing.T, core, topic string, masked bool) {
	const auditKey = "test-audit-token-independent-of-webhooks"
	dst := Destination{Name: "local", Source: "audit", Kind: "sns",
		Types: []string{"pull_artifact"}, ProjectIDs: []int64{7}, BrokerConfig: BrokerConfig{
			SNSTopicARN: "arn:aws:sns:us-east-1:123456789012:" + topic,
		}}
	newTarget := func(limit uint64) (*queue, http.Handler) {
		t.Helper()
		q, err := openQueue(filepath.Join(t.TempDir(), "events.db"), limit, []string{dst.queueName()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { q.db.Close() })
		return q, handler(token, auditKey, []Destination{dst}, q)
	}
	full, saturated := newTarget(1)
	q, available := newTarget(1 << 20)
	ack, signal, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer ack.Close()
	defer signal.Close()

	type attempt struct {
		body   []byte
		status int
	}
	var mu sync.Mutex
	var attempts []attempt
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(payload))
		target := available
		if len(attempts) == 0 {
			target = saturated
		}
		rec := httptest.NewRecorder()
		target.ServeHTTP(rec, r)
		for name, values := range rec.Header() {
			w.Header()[name] = values
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		attempts = append(attempts, attempt{payload, rec.Code})
		if len(attempts) >= 2 || rec.Code != http.StatusServiceUnavailable {
			_, _ = signal.Write([]byte{1})
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	fixtureFile := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := fixtureFile("ca.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	auth := fixtureFile("authorization", []byte("Bearer "+auditKey))
	config, err := json.Marshal(map[string]string{"otlp_endpoint": server.URL + "/v1/logs", "authorization_file": auth})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, core, "-test.run=^TestAsyncAudit$")
	cmd.Dir = dir
	cmd.Stdin = ack
	cmd.Env = []string{"CP_AUDIT_TEST_CHILD=1", "HOME=" + dir, "SSL_CERT_FILE=" + ca,
		"HARBOR_AUDIT_EXPORT_CONFIG=" + fixtureFile("config.json", config)}
	if masked {
		cmd.Env = append(cmd.Env, "GDPR_AUDIT_LOGS=true")
	}
	if err := cmd.Run(); err != nil {
		t.Fatalf("Core audit fixture failed: %v", err)
	}
	server.Close()
	if len(attempts) != 2 || attempts[0].status != http.StatusServiceUnavailable || attempts[1].status != http.StatusOK ||
		!bytes.Equal(attempts[0].body, attempts[1].body) {
		t.Fatalf("expected identical OTLP retry after saturation, got %d requests", len(attempts))
	}
	if n, err := full.pendingBytes(); err != nil || n != 0 {
		t.Fatal("saturated queue accepted data", err)
	}
	raw := string(attempts[0].body)
	if incoming(available, "POST", "/v1/logs", "Bearer "+token, "application/x-protobuf", raw).Code != http.StatusUnauthorized {
		t.Fatal("webhook credential was not rejected for OTLP")
	}

	// receiveSNS also checks that failed Publish calls retain the queued
	// record and that exactly one raw notification arrives with its event ID.
	body := receiveSNS(t, dst, q)
	const principal = "robot$example+test"
	for _, s := range []string{principal, "192.0.2.1", "docker/29"} {
		if strings.Contains(raw, s) == masked || strings.Contains(body, s) {
			t.Fatal("unexpected identity data in Core OTLP output or bridge projection")
		}
	}
	if !strings.Contains(raw, "demo/example:latest") || strings.Contains(body, "demo/example") ||
		strings.Contains(raw, "synthetic-secret") || strings.Contains(body, "synthetic-secret") {
		t.Fatal("unexpected resource or credential data")
	}
	var record struct {
		Source     string  `json:"source"`
		Type       string  `json:"type"`
		Project    int     `json:"project_id"`
		OccurAt    int64   `json:"occur_at"`
		Timestamp  uint64  `json:"time_unix_nano,string"`
		Observed   uint64  `json:"observed_time_unix_nano,string"`
		Successful bool    `json:"successful"`
		UserHash   *string `json:"user_hash"`
	}
	dec := json.NewDecoder(strings.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&record); err != nil || dec.Decode(new(any)) != io.EOF {
		t.Fatal("unexpected fields in audit message")
	}
	if masked {
		expected := sha256.Sum256([]byte(principal))
		if record.UserHash == nil || *record.UserHash != hex.EncodeToString(expected[:]) {
			t.Fatal("unexpected operator checksum")
		}
	} else if record.UserHash != nil {
		t.Fatal("unexpected operator checksum without pseudonymization")
	}
	var source logs.LogsData
	if proto.Unmarshal(attempts[0].body, &source) != nil || len(source.ResourceLogs) != 1 ||
		len(source.ResourceLogs[0].ScopeLogs) != 1 || len(source.ResourceLogs[0].ScopeLogs[0].LogRecords) != 1 {
		t.Fatal("expected a single OTLP resource, scope and record")
	}
	entry := source.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	if record.Timestamp != entry.TimeUnixNano || record.Observed != entry.ObservedTimeUnixNano ||
		record.Source != "audit" || record.Type != "pull_artifact" || record.Project != 7 || !record.Successful ||
		record.OccurAt <= 0 || int64(record.Timestamp)/int64(time.Second) != record.OccurAt {
		t.Fatal("audit operation, project, timestamp or outcome changed")
	}
	t.Log("PASS Core OTLP retry, credential separation, audited SNS redelivery and redaction")
}
