package main

import (
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
)

func journalRecord(kind string, sequence int64, action string) *logs.LogRecord {
	e := auditPull(0)
	op, resource, _ := strings.Cut(kind, "_")
	e.EventName = kind
	e.Body = attr("body", kind).Value
	e.Attributes[2] = attr("harbor.audit.operation", op)
	e.Attributes[3] = attr("harbor.audit.resource.type", resource)
	number := func(k string, v int64) *common.KeyValue {
		return &common.KeyValue{Key: k, Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: v}}}
	}
	e.Attributes = append(e.Attributes,
		attr("user.hash", strings.Repeat("a", 64)),
		attr("harbor.audit.stream_id", strings.Repeat("f", 32)),
		number("harbor.audit.sequence", sequence),
		number("harbor.audit.source_id", 9007199254740993),
	)
	if action != "" {
		e.Attributes = append(e.Attributes, attr("harbor.audit.action", action), attr("harbor.audit.scope_hash", strings.Repeat("b", 64)))
	}
	return e
}

func TestJournalBatchFitsMinimumReservation(t *testing.T) {
	records := make([]*logs.LogRecord, 64)
	for i := range records {
		records[i] = journalRecord("update_feature", (1<<63)-1-int64(i), "resetRoutes")
	}
	dst := []Destination{{Name: "audit", Kind: "webhook", Source: "audit"}}
	q, err := openQueue(filepath.Join(t.TempDir(), "events.db"), 64<<10, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	h := handler(token, auditSecret, dst, q)
	batch := auditPayload(t, auditMessage(records...))
	if res := incoming(h, "POST", "/v1/logs", "Bearer "+auditSecret, otlpMediaType, batch); res.Code != 200 {
		t.Fatal("largest batch failed on empty reservation", res.Code)
	}
}

func TestJournalProjectionAndDeliveryIDs(t *testing.T) {
	c, err := loadConfig([]byte(`{"destinations":[
        {"name":"all","source":"audit","kind":"webhook"},
        {"name":"admin","source":"audit","kind":"webhook","types":["update_feature","update_organization"]},
        {"name":"project","source":"audit","kind":"webhook","project_ids":[7]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	dst := c.Destinations
	q, err := openQueue(filepath.Join(t.TempDir(), "queue.db"), 1<<20, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	h := handler(token, auditSecret, dst, q)
	send := func(records ...*logs.LogRecord) int {
		return incoming(h, "POST", "/v1/logs", "Bearer "+auditSecret, otlpMediaType, auditPayload(t, auditMessage(records...))).Code
	}
	a := journalRecord("update_feature", 101, "bindings")
	b := journalRecord("update_organization", 102, "save")
	native := journalRecord("pull_artifact", 103, "")
	native.Attributes[0].Value.Value = &common.AnyValue_IntValue{IntValue: 7}
	// Replay with a different batch boundary. Durable records must keep IDs.
	if send(a, b, native) != 200 || send(a, b) != 200 || send(native) != 200 {
		t.Fatal("delivery failed")
	}
	for i, d := range dst {
		s := &captureSender{}
		for {
			ok, err := q.deliver(t.Context(), d.queueName(), s, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				break
			}
		}
		want := []int{3, 2, 1}[i]
		if len(s.ids) != 2*want {
			t.Fatal("unexpected class filter result", d.Name)
		}
		for k := 0; k < want; k++ {
			encoded := s.bodies[k]
			if s.ids[k] != s.ids[k+want] || strings.Contains(encoded, "sensitive") || !strings.Contains(encoded, `"source_id":"9007199254740993"`) {
				t.Fatal("unexpected stable identity or projection", d.Name)
			}
			var event auditEvent
			if err := json.Unmarshal([]byte(encoded), &event); err != nil {
				t.Fatal(err)
			}
			n := k
			if i == 2 {
				n = 2
			}
			if event.StreamID != strings.Repeat("f", 32) || event.Sequence != 101+int64(n) || event.Action != []string{"bindings", "save", ""}[n] ||
				(n < 2) != (event.ScopeHash == strings.Repeat("b", 64)) {
				t.Fatal("unexpected journal fields", d.Name)
			}
		}
	}
}

func TestRejectInvalidJournalRecord(t *testing.T) {
	invalid := []*logs.LogRecord{
		journalRecord("pull_artifact", 1, "save"),
		journalRecord("pull_artifact", 0, ""),
		journalRecord("update_feature", 1, "unrecognized"),
		journalRecord("update_feature", 1, "save"),
		journalRecord("update_organization", 2, "toggle"),
		journalRecord("update_organization", 2, ""),
	}
	for _, key := range []string{"harbor.audit.scope_hash", "harbor.audit.stream_id", "harbor.audit.sequence", "harbor.audit.source_id", "harbor.project.id"} {
		rec := journalRecord("update_feature", 41, "toggle")
		for _, kv := range rec.Attributes {
			if kv.Key == key {
				kv.Value = attr(key, "invalid").Value
			}
		}
		invalid = append(invalid, rec)
	}
	for _, r := range invalid {
		mixed := []byte(auditPayload(t, auditMessage(auditPull(7), r)))
		if _, err := auditBatch(mixed, []Destination{{Name: "audit", Source: "audit"}}); err == nil {
			t.Fatal("accepted invalid change", r.EventName)
		}
	}
}

func TestSplunkClassUsesAcceptedRoute(t *testing.T) {
	t.Setenv("TEST_SPLUNK", "Splunk example")
	for _, source := range []string{"", "webhook", "audit"} {
		d := Destination{Name: "hec", Source: source, Kind: "splunk", HTTPConfig: HTTPConfig{HeaderEnv: map[string]string{"Authorization": "TEST_SPLUNK"}}}
		h := senderFor(t, d, func(w http.ResponseWriter, r *http.Request) {
			var packet struct {
				Sourcetype string
				Event      auditEvent
			}
			if err := json.NewDecoder(r.Body).Decode(&packet); err != nil {
				t.Error(err)
			}
			expected := "harbor:webhook"
			if source == "audit" {
				expected = "harbor:audit"
			}
			if packet.Sourcetype != expected || packet.Event.Source != "audit" {
				t.Errorf("expected %s for %q, got %q", expected, source, packet.Sourcetype)
			}
			io.WriteString(w, `{"code":0}`)
		})
		// Identical JSON must receive different HEC classifications. A webhook
		// body containing "source":"audit" is still a project webhook.
		item, ok := projectAudit(journalRecord("update_feature", 11, "toggle"))
		if !ok {
			t.Fatal("journal event refused")
		}
		payload, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.Send(t.Context(), "example", payload); err != nil {
			t.Fatal(err)
		}
	}
}
