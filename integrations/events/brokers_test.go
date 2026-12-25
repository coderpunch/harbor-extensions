package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/twmb/franz-go/pkg/kgo"
)

const brokerEvent = `{"type":"PUSH_ARTIFACT"}`

func TestBrokerInvalidSettings(t *testing.T) {
	for kind, cfg := range map[string]BrokerConfig{
		"kafka":   {SQSGroupID: "unexpected"},
		"sqs":     {PubSubTopic: "unexpected"},
		"pubsub":  {KafkaBrokers: []string{"unexpected"}},
		"webhook": {KafkaPasswordEnv: "unexpected"},
	} {
		if cfg.matchesKind(kind) {
			t.Errorf("accepted extraneous settings on %s", kind)
		}
	}
	t.Setenv("KAFKA_PASSWORD", "")
	for _, d := range []Destination{
		{Kind: "other"}, {Kind: "kafka"},
		{Kind: "kafka", BrokerConfig: BrokerConfig{KafkaBrokers: []string{"host:0"}, KafkaTopic: "harbor"}},
		{Kind: "kafka", BrokerConfig: BrokerConfig{KafkaBrokers: []string{"host:9093"}, KafkaTopic: "harbor", KafkaPasswordEnv: "KAFKA_PASSWORD"}},
		{Kind: "sqs", BrokerConfig: BrokerConfig{SQSQueueURL: "http://sqs.us-east-1.amazonaws.com/123456789012/test"}},
		{Kind: "sqs", BrokerConfig: BrokerConfig{SQSQueueURL: "https://sqs.us-east-1.amazonaws.com/123456789012/test.fifo"}},
		{Kind: "pubsub", BrokerConfig: BrokerConfig{PubSubTopic: "projects/testing/topics/harbor?x=1"}},
	} {
		if _, err := newBroker(t.Context(), d); err == nil {
			t.Errorf("accepted invalid %s settings", d.Kind)
		}
	}
}

type fakeKafka struct {
	record *kgo.Record
	err    error
}

func (f *fakeKafka) Close() {}
func (f *fakeKafka) ProduceSync(_ context.Context, records ...*kgo.Record) kgo.ProduceResults {
	f.record = records[0]
	return kgo.ProduceResults{{Record: f.record, Err: f.err}}
}
func TestBrokerKafka(t *testing.T) {
	client := &fakeKafka{}
	sender := kafkaSender{client, "harbor"}
	if err := sender.Send(t.Context(), "abc", []byte(brokerEvent)); err != nil {
		t.Fatal(err)
	}
	if r := client.record; r.Topic != "harbor" || string(r.Value) != brokerEvent || string(r.Key) != "abc" {
		t.Fatal("wrong Kafka envelope")
	}
	client.err = errors.New("failed to produce")
	if !errors.Is(sender.Send(t.Context(), "abc", []byte(brokerEvent)), client.err) {
		t.Fatal("lost Kafka error")
	}
}

func TestSQSReceiverUsesConfiguredQueue(t *testing.T) {
	snsFixture(t)
	t.Setenv("AWS_ENDPOINT_URL_SQS", "https://unbound.invalid")
	d := Destination{Kind: "sqs", BrokerConfig: BrokerConfig{SQSQueueURL: "https://sqs.us-east-1.amazonaws.com/123456789012/events"}}
	s, err := newBroker(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	options := s.(*sqsSender).client.Options()
	if options.BaseEndpoint != nil || options.Region != "us-east-1" || options.HTTPClient.(*http.Client).CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("unexpected SQS endpoint override or redirect policy")
	}
}

func TestBrokerSQS(t *testing.T) {
	for _, group := range []string{"", "events"} {
		var m sqs.SendMessageInput
		ack := `{"MessageId":"42"}`
		client := sqs.NewFromConfig(aws.Config{
			Region: "us-east-1",
			Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
				return aws.Credentials{AccessKeyID: "fixture", SecretAccessKey: "fixture"}, nil
			}),
			HTTPClient: &http.Client{Transport: brokerTransport(func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				if req.URL.Host != "sqs.us-east-1.amazonaws.com" || req.URL.Scheme != "https" || !strings.HasPrefix(req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ") {
					t.Fatal("expected a signed SQS request")
				}
				if err := json.NewDecoder(req.Body).Decode(&m); err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(ack))}, nil
			})},
		})
		queue := "https://sqs.us-east-1.amazonaws.com/123456789012/events"
		if group != "" {
			queue += ".fifo"
		}
		sender := sqsSender{client, queue, group}
		if err := sender.Send(t.Context(), "abc", []byte(brokerEvent)); err != nil {
			t.Fatal(err)
		}
		if aws.ToString(m.QueueUrl) != sender.url || aws.ToString(m.MessageBody) != brokerEvent || aws.ToString(m.MessageAttributes["event_id"].StringValue) != "abc" {
			t.Fatal("wrong SQS message")
		}
		if group == "" && (m.MessageGroupId != nil || m.MessageDeduplicationId != nil) {
			t.Fatal("FIFO fields on standard queue")
		}
		if group != "" && (aws.ToString(m.MessageGroupId) != group || aws.ToString(m.MessageDeduplicationId) != "abc") {
			t.Fatal("missing FIFO fields")
		}
		ack = "{}"
		if sender.Send(t.Context(), "abc", []byte(brokerEvent)) == nil {
			t.Fatal("accepted missing SQS acknowledgement")
		}
	}
}

type brokerTransport func(*http.Request) (*http.Response, error)

func (f brokerTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }
func TestBrokerPubSub(t *testing.T) {
	const topic = "projects/my-project/topics/harbor"
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{
		{200, `{"messageIds":["123"]}`, true},
		{200, `{"messageIds":[]}`, false},
		{503, `{}`, false},
	} {
		client := &http.Client{Transport: brokerTransport(func(req *http.Request) (*http.Response, error) {
			if req.Method != "POST" || req.URL.String() != "https://pubsub.googleapis.com/v1/"+topic+":publish" || req.Header.Get("Content-Type") != "application/json" {
				t.Fatal("bad publish request")
			}
			defer req.Body.Close()
			var msg struct {
				Messages []struct {
					Data       []byte
					Attributes map[string]string
				}
			}
			if err := json.NewDecoder(req.Body).Decode(&msg); err != nil || len(msg.Messages) != 1 || string(msg.Messages[0].Data) != brokerEvent || msg.Messages[0].Attributes["event_id"] != "abc" {
				t.Fatal("invalid Pub/Sub envelope")
			}
			return &http.Response{StatusCode: tc.status, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
		})}
		s := pubsubSender{client, topic}
		if err := s.Send(t.Context(), "abc", []byte(brokerEvent)); (err == nil) != tc.ok {
			t.Fatalf("status %d, response %s, err %v", tc.status, tc.body, err)
		}
	}
}
