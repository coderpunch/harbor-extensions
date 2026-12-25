package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestBudgetReservations(t *testing.T) {
	for _, bad := range []string{
		`{"queue_mib":2,"destinations":[{"name":"a","queue_mib":2},{"name":"b"}]}`,
		`{"queue_mib":3,"destinations":[{"name":"a","queue_mib":2},{"name":"b","queue_mib":2}]}`,
		`{"destinations":[{"name":"a","queue_mib":18446744073709551615}]}`,
		`{"queue_mib":1,"destinations":[{"name":"a"},{"name":"b"}]}`,
	} {
		if _, err := loadConfig([]byte(bad)); err == nil {
			t.Fatal("accepted invalid budget")
		}
	}
	var audit []string
	for i := 0; i < 17; i++ {
		audit = append(audit, fmt.Sprintf(`{"name":"audit%d","source":"audit"}`, i))
	}
	for i := 16; i <= 17; i++ {
		config := `{"queue_mib":1,"destinations":[` + strings.Join(audit[:i], ",") + `]}`
		if _, err := loadConfig([]byte(config)); (err != nil) != (i == 17) {
			t.Fatal("expected a minimum 64 KiB audit reservation", i, err)
		}
	}
	c, err := loadConfig([]byte(`{"queue_mib":12,"destinations":[{"name":"a","queue_mib":8},{"name":"b","source":"audit"},{"name":"c"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	routes, err := planRoutes(c.QueueMiB<<20, c.Destinations)
	if err != nil || routes["a"].limit != 8<<20 || routes["_audit_b"].limit != 2<<20 || routes["c"].limit != 2<<20 {
		t.Fatal("unexpected reservations", err)
	}
}

// The unhealthy webhook fills its reservation. Critical audit traffic on
// another route must continue, with separate status and persistent retry data.
func TestIsolatedBackpressureAndReplay(t *testing.T) {
	p := filepath.Join(t.TempDir(), "queue.db")
	fail := true
	var attempts []string
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, err := io.ReadAll(r.Body)
		if err != nil || string(request) != push {
			t.Error("unexpected webhook")
		}
		attempts = append(attempts, r.Header.Get("Idempotency-Key"))
		if fail {
			w.WriteHeader(503)
		}
	}))
	defer receiver.Close()
	dst := []Destination{
		{Name: "offline", Kind: "webhook", HTTPConfig: HTTPConfig{URL: receiver.URL}},
		{Name: "critical", Kind: "webhook", Source: "audit", HTTPConfig: HTTPConfig{URL: "https://critical.invalid"}},
	}
	send, err := newSender(t.Context(), dst[0])
	if err != nil {
		t.Fatal(err)
	}
	defer send.Close()
	send.(*httpSender).client.Transport = receiver.Client().Transport
	// One webhook fits in its reservation. The filtered audit representation
	// is smaller than the original Harbor webhook.
	budget := uint64(len(push) + 17)
	open := func() (*queue, http.Handler) {
		q, err := openQueue(p, 2*budget, dst)
		if err != nil {
			t.Fatal(err)
		}
		return q, handler(token, auditSecret, dst, q)
	}
	q, h := open()
	status := func(source, name, credential string) routeStatus {
		t.Helper()
		res := incoming(h, "GET", "/status/"+source, "Bearer "+credential, "", "")
		var data map[string]routeStatus
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &data) != nil || len(data) != 1 || data[name].Limit != budget || strings.Contains(res.Body.String(), "identity") {
			t.Fatal("unexpected route status", res.Body.String())
		}
		return data[name]
	}
	for _, tc := range []struct{ path, credential string }{{"webhook", auditSecret}, {"audit", token}} {
		if res := incoming(h, "GET", "/status/"+tc.path, "Bearer "+tc.credential, "", ""); res.Code != 401 {
			t.Fatal("cross-source status access")
		}
	}
	post := func() int { return incoming(h, "POST", "/events", "Bearer "+token, "application/json", push).Code }
	if post() != 202 {
		t.Fatal("initial message refused")
	}
	if ok, err := q.deliver(t.Context(), "offline", send, time.Now()); err != nil || !ok {
		t.Fatal("failed to schedule retry", err)
	}
	if post() != 503 {
		t.Fatal("saturated receiver should reject the next matching request")
	}
	record := auditPayload(t, auditMessage(auditPull(9)))
	if res := incoming(h, "POST", "/v1/logs", "Bearer "+auditSecret, otlpMediaType, record); res.Code != 200 {
		t.Fatal("audit route blocked", res.Code)
	}
	sink := &captureSender{}
	if ok, err := q.deliver(t.Context(), "_audit_critical", sink, time.Now()); err != nil || !ok || len(sink.ids) != 1 {
		t.Fatal("critical audit delivery failed", err)
	}
	accepted := status("audit", "critical", auditSecret)
	if accepted.Accepted != 1 || accepted.Delivered != 1 || accepted.Pending != 0 || accepted.Bytes != 0 || accepted.Full != 0 {
		t.Fatalf("audit status %+v", accepted)
	}
	if err = q.db.Close(); err != nil {
		t.Fatal(err)
	}
	q, h = open()
	defer q.db.Close()
	waiting := status("webhook", "offline", token)
	if waiting.Full != 1 || waiting.Failures != 1 || waiting.Accepted != 1 || waiting.Bytes != budget || waiting.Pending != 1 {
		t.Fatalf("pending status %+v", waiting)
	}
	fail = false
	if ok, err := q.deliver(t.Context(), "offline", send, time.Now().Add(time.Hour)); err != nil || !ok {
		t.Fatal(err)
	}
	drained := status("webhook", "offline", token)
	if len(attempts) != 2 || attempts[0] == "" || attempts[0] != attempts[1] || drained.Bytes != 0 || drained.Pending != 0 || drained.Delivered != 1 || drained.Full != 1 || drained.Failures != 1 {
		t.Fatalf("retry was not accounted for %+v", drained)
	}
}

func TestIsolatedReservationsKeepMixedBatchAtomic(t *testing.T) {
	dst := []Destination{
		{Name: "one", Source: "audit", Kind: "webhook", ProjectIDs: []int64{1}},
		{Name: "two", Source: "audit", Kind: "webhook", ProjectIDs: []int64{2}},
	}
	one := auditPayload(t, auditMessage(auditPull(1)))
	mixed := auditPayload(t, auditMessage(auditPull(2), auditPull(1)))
	delivery, err := auditBatch([]byte(one), dst)
	if err != nil || len(delivery) != 1 {
		t.Fatal("expected one message", err)
	}
	// The first route fills before a mixed OTLP batch arrives.
	limit := 2 * uint64(len(delivery[0].body)+17)
	q, err := openQueue(filepath.Join(t.TempDir(), "queue.db"), limit, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	h := handler(token, auditSecret, dst, q)
	post := func(body string) int {
		return incoming(h, "POST", "/v1/logs", "Bearer "+auditSecret, otlpMediaType, body).Code
	}
	if post(one) != 200 || post(mixed) != 503 {
		t.Fatal("mixed batch must retry")
	}
	s := &captureSender{}
	take := func(d Destination, want bool) {
		t.Helper()
		ok, err := q.deliver(t.Context(), d.queueName(), s, time.Now())
		if err != nil || ok != want {
			t.Fatal("unexpected delivery for", d.Name, err)
		}
	}
	take(dst[1], false)
	take(dst[0], true)
	if post(mixed) != 200 {
		t.Fatal("retry failed after drain")
	}
	for _, d := range dst {
		take(d, true)
		take(d, false)
	}
	if len(s.ids) != 3 || s.ids[0] != s.ids[1] || s.ids[1] == s.ids[2] {
		t.Fatal("unexpected replay identities")
	}
}

func TestBindingGuardsAndDrain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "q")
	original := Destination{Name: "priority", Kind: "webhook", Types: []string{"PUSH_ARTIFACT", "DELETE_ARTIFACT"}, Projects: []string{"library"}, HTTPConfig: HTTPConfig{URL: "https://old.invalid", HeaderEnv: map[string]string{"Authorization": "SERVICE_TOKEN"}}}
	open := func(d Destination) (*queue, error) { return openQueue(path, 4<<20, []Destination{d}) }
	q, err := open(original)
	if err != nil {
		t.Fatal(err)
	}
	if err = q.enqueue([]string{original.Name}, []byte(push), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err = q.db.Close(); err != nil {
		t.Fatal(err)
	}
	if changed, err := openQueue(path, uint64(len(push)), []Destination{original}); err == nil {
		changed.db.Close()
		t.Fatal("allowed shrink below pending bytes")
	}
	for _, change := range []func(*Destination){
		func(d *Destination) { d.URL = "https://new.invalid" },
		func(d *Destination) { d.Kind = "splunk" },
		func(d *Destination) { d.Source = "audit" },
		func(d *Destination) { d.Projects = []string{"new"} },
		func(d *Destination) { d.Repositories = []string{"new/worker"} },
		func(d *Destination) { d.Types = []string{"PULL_ARTIFACT"} },
		func(d *Destination) { d.HeaderEnv = map[string]string{"Authorization": "OTHER_TOKEN"} },
		func(d *Destination) { d.Name = "different" },
	} {
		d := original
		change(&d)
		if changed, err := open(d); err == nil {
			changed.db.Close()
			t.Fatal("accepted changed target with pending data")
		}
	}
	// Rotation of a secret's value, an equivalent selector and a new
	// capacity allocation do not change where pending data is sent.
	d := original
	d.QueueMiB = 1
	d.Source = "webhook"
	d.Types = []string{"DELETE_ARTIFACT", "PUSH_ARTIFACT", "PUSH_ARTIFACT"}
	t.Setenv("SERVICE_TOKEN", "replacement")
	q, err = open(d)
	if err != nil {
		t.Fatal(err)
	}
	sink := &captureSender{}
	if ok, err := q.deliver(t.Context(), original.Name, sink, time.Now()); !ok || err != nil || len(sink.bodies) != 1 || sink.bodies[0] != push {
		t.Fatal("lost pending delivery", err)
	}
	if err = q.db.Close(); err != nil {
		t.Fatal(err)
	}
	d.URL = "https://new.invalid"
	q, err = open(d)
	if err != nil {
		t.Fatal("drained destination failed to rebind", err)
	}
	defer q.db.Close()
	if ok, err := q.deliver(t.Context(), d.Name, sink, time.Now()); ok || err != nil {
		t.Fatal("old delivery inherited after drain")
	}
}

func TestLegacyQueueMigration(t *testing.T) {
	p := filepath.Join(t.TempDir(), "events.db")
	original, err := bolt.Open(p, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce the exact pre-binding bucket layout and aggregate accounting.
	err = original.Update(func(tx *bolt.Tx) error {
		total, err := tx.CreateBucket([]byte("_bytes"))
		if err != nil {
			return err
		}
		b, err := tx.CreateBucket([]byte("hook"))
		if err != nil {
			return err
		}
		if err := put(b, time.Now(), append([]byte{0}, push...)); err != nil {
			return err
		}
		return total.SetSequence(uint64(len(push) + 17))
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = original.Close(); err != nil {
		t.Fatal(err)
	}
	routes := []Destination{{Name: "hook", Kind: "webhook", HTTPConfig: HTTPConfig{URL: "https://new.invalid"}}}
	if q, err := openQueue(p, 1<<20, routes); err == nil || !strings.Contains(err.Error(), "unbound legacy") {
		if err == nil {
			q.db.Close()
		}
		t.Fatal("expected a legacy drain instruction", err)
	}
	original, err = bolt.Open(p, 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = original.Update(func(tx *bolt.Tx) error {
		if tx.Bucket(bindings) != nil {
			return errors.New("failed migration wrote metadata")
		}
		b := tx.Bucket([]byte("hook"))
		k, v := b.Cursor().First()
		if string(v[1:]) != push {
			return errors.New("legacy message changed")
		}
		if err := b.Delete(k); err != nil {
			return err
		}
		return tx.Bucket(byteCount).SetSequence(0)
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = original.Close(); err != nil {
		t.Fatal(err)
	}
	q, err := openQueue(p, 1<<20, routes)
	if err != nil {
		t.Fatal("empty legacy queue should upgrade", err)
	}
	defer q.db.Close()
	if n, err := q.pendingBytes(); err != nil || n != 0 {
		t.Fatal("bad migration", err)
	}
}

func TestReceiverIdentityIncludesBrokerAndSelectors(t *testing.T) {
	for _, spec := range []string{
		`"kafka_topic":"%s"`,
		`"kafka_brokers":["%s:9093"]`,
		`"sqs_queue_url":"https://sqs.us-east-1.amazonaws.com/123456789012/%s"`,
		`"sns_topic_arn":"arn:aws:sns:us-east-1:123456789012:%s"`,
		`"pubsub_topic":"projects/project/topics/%s"`,
		`"index":"%s"`,
		`"artifact_index":"%s"`,
		`"project_ids":[%s]`,
	} {
		digest := func(value string) string {
			var d Destination
			if err := json.Unmarshal([]byte(fmt.Sprintf("{"+spec+"}", value)), &d); err != nil {
				t.Fatal(err)
			}
			id, err := routeIdentity(d)
			if err != nil {
				t.Fatal(err)
			}
			return id
		}
		if digest("1") == digest("2") {
			t.Fatal("ignored receiver field", spec)
		}
	}
}
