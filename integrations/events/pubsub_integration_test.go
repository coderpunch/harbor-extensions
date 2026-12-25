//go:build integration

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLocalPubSub runs with Google's disposable Pub/Sub emulator. The transport
// accepts only the expected Pub/Sub URL and dials the supplied loopback port.
// Neither the Google credential provider nor a network proxy is involved.
func TestLocalPubSub(t *testing.T) {
	port := os.Getenv("HARBOR_TEST_PUBSUB_PORT")
	if port == "" {
		t.Skip("start the local emulator with live_local/pubsub.py")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		t.Fatal("invalid emulator port")
	}
	const project = "projects/harbor-local"
	const topic = project + "/topics/harbor-events"
	const subscription = project + "/subscriptions/harbor-reader"
	const base = "https://pubsub.googleapis.com/v1/"
	var publishStatus int
	transport := &http.Transport{}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: brokerTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.Scheme != "https" || req.URL.Host != "pubsub.googleapis.com" || req.Header.Get("Authorization") != "" {
				return nil, fmt.Errorf("unexpected destination or authorization")
			}
			local := req.Clone(req.Context())
			local.URL.Scheme = "http"
			local.URL.Host = "127.0.0.1:" + port
			local.Host = local.URL.Host
			resp, err := transport.RoundTrip(local)
			if err == nil && req.Method == "POST" && req.URL.Path == "/v1/"+topic+":publish" {
				publishStatus = resp.StatusCode
			}
			return resp, err
		}),
	}
	call := func(method, path, payload string, result any) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, base+path, strings.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s %s: %s", method, path, resp.Status)
		}
		if result != nil {
			if err := json.NewDecoder(resp.Body).Decode(result); err != nil {
				t.Fatal(err)
			}
		}
	}

	dest := Destination{Name: "local", Kind: "pubsub", BrokerConfig: BrokerConfig{PubSubTopic: topic}}
	q, err := openQueue(filepath.Join(t.TempDir(), "queue.db"), 1<<20, []Destination{dest})
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	sender := &pubsubSender{client: client, topic: topic}

	ingress := handler(token, "", []Destination{dest}, q)
	if res := incoming(ingress, "POST", "/events", "Bearer "+token, "application/json", push); res.Code != http.StatusAccepted {
		t.Fatalf("unexpected ingress status %d", res.Code)
	}
	deliver := func(now time.Time, wantStatus int) {
		t.Helper()
		publishStatus = 0
		if ok, err := q.deliver(t.Context(), dest.Name, sender, now); err != nil || !ok {
			t.Fatalf("delivery attempt failed: %v (ready %v)", err, ok)
		}
		if publishStatus != wantStatus {
			t.Fatalf("publish status %d, want %d", publishStatus, wantStatus)
		}
		expectPending := wantStatus != http.StatusOK
		if n, err := q.pendingBytes(); err != nil || (n > 0) != expectPending {
			t.Fatalf("queue has %d bytes, expected pending=%v, err=%v", n, expectPending, err)
		}
	}
	// An absent topic must leave the event queued. Create it and subscribe
	// before replaying the retry so a lost or premature ACK fails this test.
	deliver(time.Now(), http.StatusNotFound)
	call("PUT", topic, "{}", nil)
	call("PUT", subscription, `{"topic":"`+topic+`"}`, nil)
	deliver(time.Now().Add(time.Minute), http.StatusOK)

	var reply struct {
		ReceivedMessages []struct {
			AckID   string `json:"ackId"`
			Message struct {
				Data       []byte            `json:"data"`
				MessageID  string            `json:"messageId"`
				Attributes map[string]string `json:"attributes"`
			} `json:"message"`
		} `json:"receivedMessages"`
	}
	call("POST", subscription+":pull", `{"maxMessages":1}`, &reply)
	if len(reply.ReceivedMessages) != 1 {
		t.Fatalf("received %d messages", len(reply.ReceivedMessages))
	}
	got := reply.ReceivedMessages[0]
	if got.AckID == "" || got.Message.MessageID == "" || !bytes.Equal(got.Message.Data, []byte(push)) ||
		got.Message.Attributes["event_id"] != fmt.Sprintf("%x", sha256.Sum256([]byte(push))) {
		t.Fatal("expected original Harbor body, SHA-256 event ID and Pub/Sub message and ack IDs")
	}
	ack, err := json.Marshal(map[string][]string{"ackIds": {got.AckID}})
	if err != nil {
		t.Fatal(err)
	}
	call("POST", subscription+":acknowledge", string(ack), nil)
}
