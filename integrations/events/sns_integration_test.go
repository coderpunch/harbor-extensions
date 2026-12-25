//go:build integration

package main

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
)

//go:embed independent.example.json
var independentExample []byte

func TestLocalSNS(t *testing.T) {
	if os.Getenv("HARBOR_TEST_SNS_PORT") == "" {
		t.Skip("launch through live_local/sns.py")
	}
	t.Run("independent-audit-subscribers", func(t *testing.T) {
		c, err := loadConfig(independentExample)
		if err != nil {
			t.Fatal(err)
		}
		q, err := openQueue(filepath.Join(t.TempDir(), "events.db"), c.QueueMiB<<20, c.Destinations)
		if err != nil {
			t.Fatal(err)
		}
		defer q.db.Close()
		h := handler(token, auditSecret, c.Destinations, q)
		body := auditPayload(t, auditMessage(journalRecord("update_feature", 92, "toggle")))
		if res := incoming(h, "POST", "/v1/logs", "Bearer "+auditSecret, otlpMediaType, body); res.Code != 200 {
			t.Fatal("unexpected audit response", res.Code)
		}
		if got := receiveSNS(t, c.Destinations[0], q); !strings.Contains(got, `"sequence":"92"`) {
			t.Fatal("missing administrative sequence")
		}
	})
	for _, name := range []string{"events", "events.fifo"} {
		t.Run(name, func(t *testing.T) {
			group := ""
			if strings.HasSuffix(name, ".fifo") {
				group = "artifacts"
			}
			dest := Destination{Name: "local", Kind: "sns", BrokerConfig: BrokerConfig{
				SNSTopicARN: "arn:aws:sns:us-east-1:123456789012:" + name, SNSGroupID: group,
			}}
			q, err := openQueue(filepath.Join(t.TempDir(), "events.db"), 1<<20, []Destination{dest})
			if err != nil {
				t.Fatal(err)
			}
			defer q.db.Close()
			h := handler(token, "", []Destination{dest}, q)
			if res := incoming(h, "POST", "/events", "Bearer "+token, "application/json", push); res.Code != http.StatusAccepted {
				t.Fatalf("ingress status %d", res.Code)
			}
			if receiveSNS(t, dest, q) != push {
				t.Fatal("unexpected SNS body")
			}
		})
	}
}

// The local launcher supplies only dummy credentials and a loopback port.
// Vary the transport in this test only, leaving the SDK's signed SNS request intact.
func receiveSNS(t *testing.T, dest Destination, q *queue) string {
	t.Helper()
	ctx := t.Context()
	name := strings.TrimPrefix(dest.SNSTopicARN, "arn:aws:sns:us-east-1:123456789012:")
	group := dest.SNSGroupID
	base, client := localService(t, "SNS")
	t.Setenv("AWS_ACCESS_KEY_ID", "fixture")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "no-credentials"))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "no-profile"))
	var status int
	transport := brokerTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodPost || req.URL.Scheme != "https" || req.URL.Host != "sns.us-east-1.amazonaws.com" ||
			!strings.HasPrefix(req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=fixture/") {
			return nil, fmt.Errorf("unexpected SNS request")
		}
		local := req.Clone(req.Context())
		local.URL.Scheme = "http"
		local.URL.Host = strings.TrimPrefix(base, "http://")
		local.Host = local.URL.Host
		resp, err := client.Transport.RoundTrip(local)
		if err == nil {
			status = resp.StatusCode
		}
		return resp, err
	})
	cfg := aws.Config{
		Region: "us-east-1", BaseEndpoint: aws.String(base), HTTPClient: client,
		Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "fixture", SecretAccessKey: "fixture"}, nil
		}),
	}
	topics, queues := sns.NewFromConfig(cfg), sqs.NewFromConfig(cfg)
	topic := &sns.CreateTopicInput{Name: aws.String(name)}
	target := &sqs.CreateQueueInput{QueueName: aws.String(name)}

	if group != "" {
		topic.Attributes = map[string]string{"FifoTopic": "true"}
		target.Attributes = map[string]string{"FifoQueue": "true"}
	}
	sender, err := newSNSSender(ctx, dest, transport)
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	deliver := func(now time.Time, want int) {
		t.Helper()
		status = 0
		if ready, err := q.deliver(ctx, dest.queueName(), sender, now); err != nil || !ready {
			t.Fatal("expected queued event", err)
		}
		if status != want {
			t.Fatalf("publish status %d, want %d", status, want)
		}
		if n, err := q.pendingBytes(); err != nil || (n == 0) != (want == http.StatusOK) {
			t.Fatalf("queued bytes %d after status %d, err=%v", n, want, err)
		}
	}
	// A missing topic must leave the original event on disk.
	deliver(time.Now(), http.StatusNotFound)
	topicOut, err := topics.CreateTopic(ctx, topic)
	if err != nil || aws.ToString(topicOut.TopicArn) != dest.SNSTopicARN {
		t.Fatal("unexpected test topic", err)
	}
	queueOut, err := queues.CreateQueue(ctx, target)
	if err != nil || !strings.HasPrefix(aws.ToString(queueOut.QueueUrl), base+"/") {
		t.Fatal("unexpected test queue", err)
	}
	_, err = topics.Subscribe(ctx, &sns.SubscribeInput{
		TopicArn: topicOut.TopicArn, Protocol: aws.String("sqs"),
		Endpoint:   aws.String("arn:aws:sqs:us-east-1:123456789012:" + name),
		Attributes: map[string]string{"RawMessageDelivery": "true"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var delayed *sqs.CreateQueueOutput
	if name == "harbor-audit" {
		// Leave one subscriber idle while a separate queue handles the audit.
		delayed, err = queues.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: aws.String("delayed")})
		if err != nil || !strings.HasPrefix(aws.ToString(delayed.QueueUrl), base+"/") {
			t.Fatal("unexpected second queue", err)
		}
		_, err = topics.Subscribe(ctx, &sns.SubscribeInput{
			TopicArn: topicOut.TopicArn, Protocol: aws.String("sqs"),
			Endpoint:   aws.String("arn:aws:sqs:us-east-1:123456789012:delayed"),
			Attributes: map[string]string{"RawMessageDelivery": "true"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	deliver(time.Now().Add(time.Minute), http.StatusOK)
	msgs, err := queues.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
		QueueUrl: queueOut.QueueUrl, WaitTimeSeconds: 1, MaxNumberOfMessages: 10,
		MessageAttributeNames:       []string{"All"},
		MessageSystemAttributeNames: []types.MessageSystemAttributeName{types.MessageSystemAttributeNameAll},
	})
	if err != nil || len(msgs.Messages) != 1 {
		t.Fatal("expected one delivered SNS notification", err)
	}
	msg := msgs.Messages[0]
	body := aws.ToString(msg.Body)
	id := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	if body == "" || aws.ToString(msg.MessageAttributes["event_id"].StringValue) != id {
		t.Fatal("missing body or unexpected event ID")
	}
	if group != "" && (msg.Attributes["MessageGroupId"] != group || msg.Attributes["MessageDeduplicationId"] != id) {
		t.Fatal("unexpected FIFO group or deduplication ID")
	}
	if delayed != nil {
		late, err := queues.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{
			QueueUrl: delayed.QueueUrl, WaitTimeSeconds: 1, MessageAttributeNames: []string{"All"},
		})
		if err != nil || len(late.Messages) != 1 || aws.ToString(late.Messages[0].Body) != body ||
			aws.ToString(late.Messages[0].MessageAttributes["event_id"].StringValue) != id {
			t.Fatal("delayed subscriber did not recover the original audit record", err)
		}
	}
	return body
}
