//go:build integration

package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

// Only loopback is allowed. Strip proxy settings and fail any unexpected host
// or redirect before it can send a credential or message off this machine.
func localService(t *testing.T, name string) (string, *http.Client) {
	t.Helper()
	port := os.Getenv("HARBOR_TEST_" + name + "_PORT")
	if port == "" {
		t.Skip("launch through live_local/services.py")
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 || port != strconv.Itoa(int(p)) {
		t.Fatal("invalid test port")
	}
	addr := "127.0.0.1:" + port
	tr := &http.Transport{}
	t.Cleanup(tr.CloseIdleConnections)
	return "http://" + addr, &http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: brokerTransport(func(r *http.Request) (*http.Response, error) {
			if r.URL.Scheme != "http" || r.URL.Host != addr {
				return nil, fmt.Errorf("non-local service address")
			}
			return tr.RoundTrip(r)
		}),
	}
}

func TestLocalSQS(t *testing.T) {
	base, client := localService(t, "SQS")
	c := sqs.New(sqs.Options{
		BaseEndpoint: aws.String(base), Region: "us-east-1", HTTPClient: client,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "local", SecretAccessKey: "fixture"}, nil
		}),
	})
	for _, name := range []string{"harbor", "harbor.fifo"} {
		t.Run(name, func(t *testing.T) {
			opts := sqs.CreateQueueInput{QueueName: aws.String(name)}
			fifo := strings.HasSuffix(name, ".fifo")
			group := ""
			if fifo {
				opts.Attributes = map[string]string{"FifoQueue": "true"}
				group = "artifacts"
			}
			out, err := c.CreateQueue(t.Context(), &opts)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(aws.ToString(out.QueueUrl), base+"/") {
				t.Fatal("unexpected queue URL")
			}
			s := sqsSender{client: c, url: *out.QueueUrl, group: group}
			queue, err := openQueue(filepath.Join(t.TempDir(), "queue.db"), 1<<20, []Destination{{Name: "local", Kind: "sqs", BrokerConfig: BrokerConfig{SQSQueueURL: *out.QueueUrl, SQSGroupID: group}}})
			if err != nil {
				t.Fatal(err)
			}
			defer queue.db.Close()
			h := handler(token, "", []Destination{{Name: "local", Kind: "sqs"}}, queue)
			if incoming(h, "POST", "/events", "Bearer "+token, "application/json", push).Code != 202 {
				t.Fatal("ingress failed")
			}
			if ok, err := queue.deliver(t.Context(), "local", &s, time.Now()); err != nil || !ok {
				t.Fatal("delivery failed", err)
			}
			if n, err := queue.pendingBytes(); err != nil || n != 0 {
				t.Fatal("missing SQS acknowledgment")
			}
			id := fmt.Sprintf("%x", sha256.Sum256([]byte(push)))
			if fifo {
				if err := s.Send(t.Context(), id, []byte(push)); err != nil {
					t.Fatal(err)
				}
			}
			read := &sqs.ReceiveMessageInput{QueueUrl: out.QueueUrl,
				MessageAttributeNames: []string{"All"}, MessageSystemAttributeNames: []types.MessageSystemAttributeName{types.MessageSystemAttributeNameAll},
				MaxNumberOfMessages: 10, WaitTimeSeconds: 1}
			page, err := c.ReceiveMessage(t.Context(), read)
			if err != nil || len(page.Messages) != 1 {
				t.Fatal("expected one message", err)
			}
			m := page.Messages[0]
			if aws.ToString(m.Body) != push || aws.ToString(m.MessageAttributes["event_id"].StringValue) != id {
				t.Fatal("wrong delivered JSON or event ID")
			}
			if fifo && (m.Attributes["MessageGroupId"] != group || m.Attributes["MessageDeduplicationId"] != id) {
				t.Fatal("FIFO metadata missing")
			}
			if _, err = c.DeleteMessage(t.Context(), &sqs.DeleteMessageInput{QueueUrl: out.QueueUrl, ReceiptHandle: m.ReceiptHandle}); err != nil {
				t.Fatal(err)
			}
			if extra, err := c.ReceiveMessage(t.Context(), read); err != nil || len(extra.Messages) != 0 {
				t.Fatal("duplicate or undeleted message", err)
			}
		})
	}
}

func TestLocalOpenSearch(t *testing.T) {
	base, client := localService(t, "OPENSEARCH")
	upstream, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(upstream)
	proxy.Transport = client.Transport
	// Only terminate TLS here. The real engine handles every index request.
	server := httptest.NewTLSServer(proxy)
	defer server.Close()
	dest := Destination{Name: "local", Kind: "opensearch", HTTPConfig: HTTPConfig{
		URL: server.URL, Index: "event-history", ArtifactIndex: "artifacts",
	}}
	s, err := newSender(t.Context(), dest)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.(*httpSender).client.Transport = server.Client().Transport
	q, err := openQueue(filepath.Join(t.TempDir(), "queue.db"), 1<<20, []Destination{dest})
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	h := handler(token, "", []Destination{dest}, q)
	send := func(body string) {
		t.Helper()
		if incoming(h, "POST", "/events", "Bearer "+token, "application/json", body).Code != 202 {
			t.Fatal("ingress failed")
		}
		ok, err := q.deliver(t.Context(), "local", s, time.Now())
		if !ok || err != nil {
			t.Fatal("delivery failed", err)
		}
		if n, err := q.pendingBytes(); err != nil || n != 0 {
			t.Fatal("OpenSearch refused event")
		}
	}
	get := func(path string, dst any) {
		t.Helper()
		resp, err := client.Get(base + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(path, resp.Status)
		}
		if err = json.NewDecoder(resp.Body).Decode(dst); err != nil {
			t.Fatal(err)
		}
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte("library/worker\x00sha256:123")))
	check := func(deleted bool, version int64) {
		t.Helper()
		var doc struct {
			Version int64 `json:"_version"`
			Source  struct {
				Deleted    bool
				Digest     string
				Repository string
			} `json:"_source"`
		}
		get("/artifacts/_doc/"+key, &doc)
		if doc.Version != version || doc.Source.Deleted != deleted || doc.Source.Digest != "sha256:123" || doc.Source.Repository != "library/worker" {
			t.Fatalf("incorrect artifact view %+v", doc)
		}
	}
	send(push)
	check(false, 3400000000)
	del := strings.Replace(push, "PUSH_ARTIFACT", "DELETE_ARTIFACT", 1)
	send(del)
	send(push) // Delayed replay should produce a version conflict, then drain.
	check(true, 3400000001)
	send(strings.Replace(push, "1700000000", "1700000001", 1))
	check(false, 3400000002)
	get("/event-history/_refresh", new(any))
	var count struct{ Count int }
	get("/event-history/_count", &count)
	if count.Count != 3 {
		t.Fatalf("replay created a duplicate event, total=%d", count.Count)
	}
}
