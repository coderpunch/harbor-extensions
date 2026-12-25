package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	token = "0123456789abcdef0123456789abcdef"
	push  = `{"type":"PUSH_ARTIFACT","occur_at":1700000000,"operator":"demo","event_data":{"repository":{"namespace":"library","repo_full_name":"library/worker"},"resources":[{"tag":"latest","digest":"sha256:123"}]}}`
)

func incoming(h http.Handler, method, endpoint, auth, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, endpoint, strings.NewReader(body))
	r.Header.Set("Content-Type", contentType)
	r.Header.Set("Authorization", auth)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestIngressAuthFilteringAndCapacity(t *testing.T) {
	c, err := loadConfig([]byte(`{"destinations":[{"name":"signed","kind":"webhook","types":["PUSH_ARTIFACT"],"projects":["library"],"repositories":["library/worker"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	q, err := openQueue(filepath.Join(t.TempDir(), "q.db"), uint64(len(push)+17), c.Destinations)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	h := handler(token, "", c.Destinations, q)
	auth := "Bearer " + token
	for _, tc := range []struct {
		auth, ct, body string
		status         int
	}{
		{"", "application/json", push, 401},
		{"Bearer wrong", "application/json", push, 401},
		{auth, "text/plain", push, 415},
		{auth, "application/json", `{"type":"TEST"}`, 400},
		{auth, "application/json", push + push, 400},
		{auth, "application/json", strings.Repeat("x", maxBody+1), 413},
		{auth, "application/json", strings.Replace(push, "PUSH_ARTIFACT", "PULL_ARTIFACT", 1), 204},
		{auth, "application/json", strings.Replace(push, "library", "elsewhere", 1), 204},
		{auth, "application/json", strings.Replace(push, "worker", "api", 1), 204},
		{auth, "application/json; charset=utf-8", push, 202},
		{auth, "application/json", push, 503},
	} {
		w := incoming(h, "POST", "/events", tc.auth, tc.ct, tc.body)
		if w.Code != tc.status {
			t.Fatalf("got %d, want %d", w.Code, tc.status)
		}
	}
	if incoming(h, "GET", "/status", "", "", "").Code != 401 {
		t.Fatal("unauthorized status")
	}
	status := incoming(h, "GET", "/status", auth, "", "")
	var result map[string]uint64
	if status.Code != 200 || json.Unmarshal(status.Body.Bytes(), &result) != nil || result["queued_bytes"] != q.limit {
		t.Fatal("incorrect queue accounting")
	}
	if incoming(h, "GET", "/healthz", "", "", "").Code != 204 {
		t.Fatal("missing probe")
	}
}

type captureSender struct {
	fail   bool
	ids    []string
	bodies []string
}

func (s *captureSender) Send(ctx context.Context, id string, body []byte) error {
	s.ids = append(s.ids, id)
	s.bodies = append(s.bodies, string(body))
	if s.fail {
		return errors.New("destination unavailable")
	}
	return nil
}
func (s *captureSender) Close() {}

func TestQueueAtomicFanoutAndRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events.db")
	names := []string{"good", "retry"}
	dst := []Destination{{Name: "good"}, {Name: "retry"}}
	now := time.Now()
	size := uint64(len(push) + 17)
	q, err := openQueue(path, size, dst)
	if err != nil {
		t.Fatal(err)
	}
	if !errors.Is(q.enqueue(names, []byte(push), now), errFull) {
		t.Fatal("expected backpressure")
	}
	deliver := func(name string, s Sender, at time.Time, want bool) {
		t.Helper()
		ok, err := q.deliver(t.Context(), name, s, at)
		if ok != want || err != nil {
			t.Fatalf("destination=%s ready=%t, want=%t, err=%v", name, ok, want, err)
		}
	}
	good, bad := &captureSender{}, &captureSender{fail: true}
	deliver("good", good, now, false)
	if err = q.db.Close(); err != nil {
		t.Fatal(err)
	}
	q, err = openQueue(path, 2*size, dst)
	if err != nil {
		t.Fatal(err)
	}
	if err = q.enqueue(names, []byte(push), now); err != nil {
		t.Fatal(err)
	}
	deliver("retry", bad, now, true)
	deliver("good", good, now, true)
	deliver("retry", bad, now, false)
	if pending, err := q.pendingBytes(); err != nil || pending != size {
		t.Fatal("expected one pending copy")
	}
	if err = q.db.Close(); err != nil {
		t.Fatal(err)
	}
	if removed, err := openQueue(path, 2*size, dst[:1]); err == nil {
		removed.db.Close()
		t.Fatal("removed active destination")
	}
	q, err = openQueue(path, 2*size, dst)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	later := time.Now().Add(time.Hour)
	bad.fail = false
	deliver("good", good, later, false)
	deliver("retry", bad, later, true)
	deliver("retry", bad, later, false)
	if len(good.ids) != 1 || len(bad.ids) != 2 || good.ids[0] != bad.ids[0] || bad.ids[1] != bad.ids[0] || bad.bodies[1] != push {
		t.Fatal("retry lost original body or stable ID")
	}
	if pending, err := q.pendingBytes(); err != nil || pending != 0 {
		t.Fatal("queue failed to drain")
	}
}

func TestRetryDoesNotBlockNewEvents(t *testing.T) {
	q, err := openQueue(filepath.Join(t.TempDir(), "events.db"), 1<<20, []Destination{{Name: "hook"}})
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	s := &captureSender{fail: true}
	start := time.Now()
	for _, body := range []string{"first", "second"} {
		if err = q.enqueue([]string{"hook"}, []byte(body), start); err != nil {
			t.Fatal(err)
		}
		if ok, err := q.deliver(t.Context(), "hook", s, start); !ok || err != nil {
			t.Fatal(err)
		}
		s.fail = false
	}
	if len(s.bodies) != 2 || s.bodies[1] != "second" {
		t.Fatal("poison event blocked delivery")
	}
}

func TestExamplesAndInvalidConfig(t *testing.T) {
	data, err := os.ReadFile("config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := loadConfig(data)
	if err != nil || len(c.Destinations) != 7 {
		t.Fatalf("example config: %v", err)
	}
	for _, bad := range []string{`{}`, `{"destinations":[{"name":"x","typo":true}]}`, `{"destinations":[{"name":"a"},{"name":"a"}]}`, `{"destinations":[{"name":"one","projects":[""]}]}`, `{"destinations":[{"name":"_bytes"}]}`, string(data) + "{}"} {
		if _, err = loadConfig([]byte(bad)); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
	if serve(t.Context(), "", "", "", "", c, "short") == nil {
		t.Fatal("accepted weak ingress auth")
	}
	for _, bad := range []Destination{
		{Kind: "unknown"},
		{Kind: "webhook", HTTPConfig: HTTPConfig{URL: "http://example.org"}},
		{Kind: "webhook", HTTPConfig: HTTPConfig{URL: "https://user:pass@example.org"}},
		{Kind: "webhook", HTTPConfig: HTTPConfig{URL: "https://example.org", HMACEnv: "EVENTS_TEST_NO_SIGNING_KEY"}},
		{Kind: "splunk", HTTPConfig: HTTPConfig{URL: "https://example.org"}},
		{Kind: "opensearch", HTTPConfig: HTTPConfig{URL: "https://example.org", Index: "../unsafe"}},
		{Kind: "elasticsearch", HTTPConfig: HTTPConfig{URL: "https://example.org", Index: "archive", ArtifactIndex: "archive"}},
	} {
		if _, err = newSender(t.Context(), bad); err == nil {
			t.Fatalf("accepted invalid %q", bad.Kind)
		}
	}
}

func senderFor(t *testing.T, d Destination, fn http.HandlerFunc) *httpSender {
	t.Helper()
	server := httptest.NewTLSServer(fn)
	t.Cleanup(server.Close)
	d.URL = server.URL
	s, err := newSender(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	h := s.(*httpSender)
	h.client.Transport = server.Client().Transport
	t.Cleanup(h.Close)
	return h
}

func TestWebhookAndRedirect(t *testing.T) {
	t.Setenv("TEST_HEADER", "test-value")
	t.Setenv("TEST_SIGNING_KEY", token)
	d := Destination{Kind: "webhook", HTTPConfig: HTTPConfig{HeaderEnv: map[string]string{"X-Example": "TEST_HEADER"}, HMACEnv: "TEST_SIGNING_KEY"}}
	h := senderFor(t, d, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(token))
		mac.Write(body)
		if r.Method != "POST" || string(body) != push || r.Header.Get("X-Harbor-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) || r.Header.Get("X-Example") != "test-value" || r.Header.Get("Authorization") != "" {
			t.Error("bad signed webhook")
		}
		switch r.Header.Get("Idempotency-Key") {
		case "ok":
			w.WriteHeader(204)
		case "redirect":
			http.Redirect(w, r, "/denied", http.StatusTemporaryRedirect)
		default:
			t.Error("missing ID")
		}
		if r.URL.Path != "/" {
			t.Error("followed redirect")
		}
	})
	if err := h.Send(t.Context(), "ok", []byte(push)); err != nil {
		t.Fatal(err)
	}
	if err := h.Send(t.Context(), "redirect", []byte(push)); err == nil {
		t.Fatal("followed redirect")
	}
}

func TestSplunkAck(t *testing.T) {
	t.Setenv("TEST_SPLUNK", "Splunk example")
	d := Destination{Kind: "splunk", HTTPConfig: HTTPConfig{HeaderEnv: map[string]string{"Authorization": "TEST_SPLUNK"}}}
	h := senderFor(t, d, func(w http.ResponseWriter, r *http.Request) {
		var item struct {
			Time  int64
			Event json.RawMessage
		}
		if json.NewDecoder(r.Body).Decode(&item) != nil || item.Time != 1700000000 || string(item.Event) != push || r.Header.Get("Authorization") != "Splunk example" {
			t.Error("invalid HEC envelope")
		}
		fmt.Fprintf(w, `{"code":%s}`, r.Header.Get("Idempotency-Key"))
	})
	for _, code := range []string{"0", "4", "null"} {
		if err := h.Send(t.Context(), code, []byte(push)); (err == nil) != (code == "0") {
			t.Fatalf("code=%s err=%v", code, err)
		}
	}
}

func TestSearchProjectionAndOrdering(t *testing.T) {
	for _, kind := range []string{"opensearch", "elasticsearch"} {
		t.Run(kind, func(t *testing.T) {
			d := Destination{Kind: kind, HTTPConfig: HTTPConfig{Index: "archive", ArtifactIndex: "artifacts"}}
			seen := make(chan string, 4)
			h := senderFor(t, d, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "PUT" {
					t.Error("wrong method")
				}
				data, _ := io.ReadAll(r.Body)
				if strings.HasPrefix(r.URL.Path, "/archive/_doc/") {
					if !bytes.Contains(data, []byte("event_data")) {
						t.Error("missing event")
					}
					w.WriteHeader(201)
					return
				}
				expected := fmt.Sprintf("/artifacts/_doc/%x", sha256.Sum256([]byte("library/worker\x00sha256:123")))
				if r.URL.Path != expected || r.URL.Query().Get("version_type") != "external_gte" {
					t.Error("bad artifact identity or version type")
				}
				version := r.URL.Query().Get("version")
				seen <- version
				if version == "3400000001" {
					if !bytes.Contains(data, []byte(`"deleted":true`)) {
						t.Error("missing tombstone")
					}
					w.WriteHeader(200)
				} else {
					w.WriteHeader(409)
					if strings.HasPrefix(r.Header.Get("Idempotency-Key"), "stale-") {
						fmt.Fprint(w, `{"error":{"type":"version_conflict_engine_exception"}}`)
					}
				}
			})
			del := strings.Replace(push, "PUSH_ARTIFACT", "DELETE_ARTIFACT", 1)
			if err := h.Send(t.Context(), "delete", []byte(del)); err != nil {
				t.Fatal(err)
			}
			if err := h.Send(t.Context(), "stale", []byte(push)); err != nil {
				t.Fatal(err)
			}
			if err := h.Send(t.Context(), "other", []byte(push)); err == nil {
				t.Fatal("ignored an unrelated conflict")
			}
			if len(seen) != 3 || <-seen != "3400000001" || <-seen != "3400000000" {
				t.Fatal("stale event could override delete")
			}
		})
	}
}

func TestHTTPSFanout(t *testing.T) {
	names := []string{"one", "two"}
	destinations := []Destination{{Name: "one", Kind: "webhook"}, {Name: "two", Kind: "webhook"}}
	q, err := openQueue(filepath.Join(t.TempDir(), "events.db"), 1<<20, destinations)
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()

	accepted := make(chan string, 2)
	ctx, cancel := context.WithCancel(t.Context())
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()
	for _, d := range destinations {
		s := senderFor(t, d, func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil || string(body) != push || r.Header.Get("Authorization") != "" {
				t.Error("invalid outgoing webhook")
			}
			w.WriteHeader(http.StatusAccepted)
			accepted <- d.Name + ":" + r.Header.Get("Idempotency-Key")
		})
		workers.Go(func() { q.run(ctx, d.Name, s) })
	}
	source := httptest.NewTLSServer(handler(token, "", destinations, q))
	defer source.Close()
	req, err := http.NewRequestWithContext(t.Context(), "POST", source.URL+"/events", strings.NewReader(push))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := source.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("ingress HTTP %d", resp.StatusCode)
	}
	for k := 0; k < 2; k++ {
		select {
		case id := <-accepted:
			i := slices.IndexFunc(names, func(name string) bool { return id == fmt.Sprintf("%s:%x", name, sha256.Sum256([]byte(push))) })
			if i < 0 {
				t.Fatalf("unknown or repeated delivery %q", id)
			}
			names = slices.Delete(names, i, i+1)
		case <-time.After(5 * time.Second):
			t.Fatal("worker delivery timed out")
		}
	}
}
