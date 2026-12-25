package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

const auditSecret = "independent-audit-token-for-fixtures"
const otlpMediaType = "application/x-protobuf"

func attr(key, s string) *common.KeyValue {
	return &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: s}}}
}

func auditPull(id int64) *logs.LogRecord {
	return &logs.LogRecord{
		EventName: "pull_artifact", Body: attr("body", "pull_artifact").Value, TimeUnixNano: 1700000000123456789, ObservedTimeUnixNano: 1700000000999999999,
		Attributes: []*common.KeyValue{
			{Key: "harbor.project.id", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: id}}},
			{Key: "harbor.success", Value: &common.AnyValue{Value: &common.AnyValue_BoolValue{BoolValue: true}}},
			attr("harbor.audit.operation", "pull"), attr("harbor.audit.resource.type", "artifact"),
			attr("harbor.audit.outcome", "success"), attr("harbor.audit.resource.name", "sensitive-repo"),
			attr("user_agent.original", "sensitive-agent"), attr("client.address", "sensitive-ip"),
			attr("harbor.resource", "sensitive-repository"), attr("ignored", "sensitive-secret"),
		},
	}
}

func auditMessage(rs ...*logs.LogRecord) *logs.LogsData {
	return &logs.LogsData{ResourceLogs: []*logs.ResourceLogs{{
		Resource:  &resource.Resource{Attributes: []*common.KeyValue{attr("service.name", "harbor-core")}},
		ScopeLogs: []*logs.ScopeLogs{{Scope: &common.InstrumentationScope{Name: "coderpunch.harbor.audit"}, LogRecords: rs}},
	}}}
}

func auditPayload(t *testing.T, data *logs.LogsData) string {
	t.Helper()
	b, err := proto.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAuditConfiguration(t *testing.T) {
	c, err := loadConfig([]byte(`{"destinations":[{"name":"security","source":"audit","kind":"sns","sns_topic_arn":"arn:aws:sns:us-east-1:123456789012:audit","project_ids":[7],"types":["pull_artifact"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", token, "too-short", auditSecret + "\t", auditSecret + " ", strings.Repeat("x", 4090)} {
		t.Setenv("HARBOR_AUDIT_TOKEN", bad)
		if _, err := auditCredential(c, token, "127.0.0.1:8181", false); err == nil {
			t.Fatal("accepted weak or reused audit token")
		}
	}
	t.Setenv("HARBOR_AUDIT_TOKEN", auditSecret)
	if got, err := auditCredential(c, token, "127.0.0.1:8181", false); err != nil || got != auditSecret {
		t.Fatal("expected configured token")
	}
	if _, err := auditCredential(c, token, ":8181", false); err == nil {
		t.Fatal("accepted plaintext audit on network interface")
	}
	if got, err := auditCredential(c, token, ":8181", true); err != nil || got != auditSecret {
		t.Fatal("TLS listener refused")
	}
	if _, err := loadConfig([]byte(`{"destinations":[{"name":"one","kind":"sns","source":"audit","sns_topic_arn":"arn:aws:sns:us-east-1:123456789012:both"},{"name":"two","kind":"sns","sns_topic_arn":"arn:aws:sns:us-east-1:123456789012:both"}]}`)); err == nil {
		t.Fatal("accepted shared SNS topic across sources")
	}
	for _, fields := range []string{
		`"source":"audit","projects":["x"]`, `"source":"audit","repositories":["x"]`,
		`"source":"audit","artifact_index":"x"`, `"source":"audit","types":["PULL_ARTIFACT"]`,
		`"source":"audit","project_ids":[-1]`, `"source":"webhook","project_ids":[8]`, `"source":"other"`,
	} {
		if _, err := loadConfig([]byte(`{"destinations":[{"name":"x","kind":"webhook",` + fields + `}]}`)); err == nil {
			t.Fatal("accepted incompatible source or filter", fields)
		}
	}
	// A secret alone must never expose the new endpoint.
	disabled, err := auditCredential(Config{Destinations: []Destination{{Name: "x", Kind: "webhook"}}}, token, ":8443", true)
	if err != nil || disabled != "" {
		t.Fatal("unexpected audit enablement")
	}
	if res := incoming(handler(token, disabled, nil, nil), "POST", "/v1/logs", "Bearer "+auditSecret, otlpMediaType, ""); res.Code != 404 {
		t.Fatal("audit disabled")
	}
}

func TestAuditIngressRejectsCrossSourceCredentials(t *testing.T) {
	h := handler(token, auditSecret, nil, nil)
	for _, tc := range []struct {
		method, path, auth, contentType, body string
		code                                  int
	}{
		{"POST", "/v1/logs", token, otlpMediaType, "", 401},
		{"POST", "/v1/logs", auditSecret, "application/json", "{}", 415},
		{"POST", "/v1/logs", auditSecret, otlpMediaType, "invalid", 400},
		{"POST", "/v1/logs", auditSecret, otlpMediaType, strings.Repeat("x", 512<<10+1), 413},
		{"POST", "/events", auditSecret, "application/json", push, 401},
		{"GET", "/status", auditSecret, "", "", 401},
	} {
		w := incoming(h, tc.method, tc.path, "Bearer "+tc.auth, tc.contentType, tc.body)
		if w.Code != tc.code {
			t.Fatalf("expected %d on %s, got %d", tc.code, tc.path, w.Code)
		}
	}
	for _, tc := range []struct {
		header, value string
		status        int
	}{{"Authorization", "Bearer " + auditSecret, 401}, {"Content-Encoding", "gzip", 415}} {
		r := httptest.NewRequest("POST", "/v1/logs", nil)
		r.Header.Set("Authorization", "Bearer "+auditSecret)
		r.Header.Set("Content-Type", otlpMediaType)
		r.Header.Add(tc.header, tc.value)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("unexpected status %d", w.Code)
		}
	}
}

func TestAuditRejectsMalformedBatch(t *testing.T) {
	q, err := openQueue(filepath.Join(t.TempDir(), "db"), 1<<20, []Destination{{Name: "s", Source: "audit"}})
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	h := handler(token, auditSecret, []Destination{{Name: "s", Source: "audit"}}, q)
	for _, change := range []func(*logs.ResourceLogs, *logs.LogRecord){
		func(resource *logs.ResourceLogs, r *logs.LogRecord) {
			resource.Resource.Attributes[0] = attr("service.name", "other")
		},
		func(resource *logs.ResourceLogs, r *logs.LogRecord) { resource.ScopeLogs[0].Scope.Name = "wrong" },
		func(resource *logs.ResourceLogs, r *logs.LogRecord) {
			for range 63 {
				resource.ScopeLogs[0].LogRecords = append(resource.ScopeLogs[0].LogRecords, r)
			}
		},
		func(_ *logs.ResourceLogs, r *logs.LogRecord) { r.TimeUnixNano = 0 },
		func(_ *logs.ResourceLogs, r *logs.LogRecord) { r.Attributes = nil },
		func(_ *logs.ResourceLogs, r *logs.LogRecord) { r.Attributes[0] = attr("harbor.project.id", "7") },
		func(_ *logs.ResourceLogs, r *logs.LogRecord) { r.Attributes[1] = attr("harbor.success", "true") },
		func(_ *logs.ResourceLogs, r *logs.LogRecord) {
			r.Attributes[4] = attr("harbor.audit.outcome", "failure")
		},
		func(_ *logs.ResourceLogs, r *logs.LogRecord) {
			r.Attributes = append(r.Attributes, attr("user.hash", "sensitive-text"))
		},
		func(_ *logs.ResourceLogs, r *logs.LogRecord) {
			r.Attributes = append(r.Attributes, attr("harbor.project.id", "8"))
		},
		func(_ *logs.ResourceLogs, r *logs.LogRecord) { r.EventName = "unknown_event" },
		func(_ *logs.ResourceLogs, r *logs.LogRecord) { r.Body = attr("body", "sensitive-text").Value },
	} {
		second := auditPull(7)
		data := auditMessage(auditPull(7), second)
		change(data.ResourceLogs[0], second)
		w := incoming(h, "POST", "/v1/logs", "Bearer "+auditSecret, otlpMediaType, auditPayload(t, data))
		if w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "sensitive") {
			t.Fatal("unexpected batch rejection")
		}
		if size, err := q.pendingBytes(); err != nil || size != 0 {
			t.Fatal("malformed batch left queued copies")
		}
	}
}

func TestAuditAtomicFanoutAndRecovery(t *testing.T) {
	dst := []Destination{{Name: "s", Source: "audit", ProjectIDs: []int64{7}}, {Name: "all", Source: "audit"}, {Name: "logins", Source: "audit", Types: []string{"login_user"}}, {Name: "hook"}}
	names := []string{dst[0].queueName(), dst[1].queueName(), dst[2].queueName(), dst[3].queueName()}
	path := filepath.Join(t.TempDir(), "db")
	q, err := openQueue(path, 1<<20, dst)
	if err != nil {
		t.Fatal(err)
	}
	h := handler(token, auditSecret, dst, q)
	a, b := auditPull(7), auditPull(42)
	a.Attributes = append(a.Attributes, attr("user.name", "sensitive-name"))
	b.Attributes = append(b.Attributes, attr("user.hash", strings.Repeat("c", 64)))
	b.Attributes[1].Value.Value = &common.AnyValue_BoolValue{BoolValue: false}
	b.Attributes[4] = attr("harbor.audit.outcome", "failure")
	body := auditPayload(t, auditMessage(a, b))
	items, err := auditBatch([]byte(body), dst)
	if err != nil || len(items) != 2 {
		t.Fatal("valid payload refused", err)
	}
	post := func() *httptest.ResponseRecorder {
		return incoming(h, "POST", "/v1/logs", "Bearer "+auditSecret, otlpMediaType, body)
	}
	// Enough space in the all-events bucket for the first record only.
	all := dst[1].queueName()
	original := q.routes[all]
	reduced := original
	reduced.limit = uint64(len(items[0].body) + 17)
	q.routes[all] = reduced
	if res := post(); res.Code != 503 || res.Header().Get("Retry-After") != "2" {
		t.Fatal("expected retryable rejection")
	}
	if size, err := q.pendingBytes(); err != nil || size != 0 {
		t.Fatal("partial queue transaction")
	}
	q.routes[all] = original
	if res := post(); res.Code != 200 || res.Body.Len() != 0 || res.Header().Get("Content-Type") != otlpMediaType {
		t.Fatal("bad OTLP acknowledgment")
	}
	if res := incoming(h, "POST", "/events", "Bearer "+token, "application/json", push); res.Code != 202 {
		t.Fatal("expected webhook accepted separately")
	}
	if err := q.db.Close(); err != nil {
		t.Fatal(err)
	}
	if moved, err := openQueue(path, 1<<20, []Destination{{Name: "s"}, {Name: "all"}, {Name: "logins"}, {Name: "hook"}}); err == nil {
		moved.db.Close()
		t.Fatal("allowed queue to cross trust boundary")
	}
	q, err = openQueue(path, 1<<20, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	for i, name := range names {
		s := &captureSender{}
		for {
			ok, err := q.deliver(t.Context(), name, s, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				break
			}
		}
		if len(s.bodies) != []int{1, 2, 0, 1}[i] {
			t.Fatal("unexpected fan-out", name)
		}
		for k, body := range s.bodies {
			if name == "hook" {
				if body != push {
					t.Fatal("audit data in webhook destination")
				}
				continue
			}
			var out auditEvent
			if err := json.Unmarshal([]byte(body), &out); err != nil || strings.Contains(body, "sensitive") || out.Type != "pull_artifact" || out.Source != "audit" || out.OccurAt != 1700000000 || out.Nanos != a.TimeUnixNano {
				t.Fatal("bad audit data", err)
			}
			if k == 0 && (out.ProjectID != 7 || !out.Successful || out.UserHash != "") {
				t.Fatal("invalid projection of success")
			}
			if k == 1 && (out.ProjectID != 42 || out.Successful || out.UserHash != strings.Repeat("c", 64)) {
				t.Fatal("invalid projection of failure")
			}
		}
	}
}
