package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/scram"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

type BrokerConfig struct {
	KafkaBrokers       []string `json:"kafka_brokers"`
	KafkaTopic         string   `json:"kafka_topic"`
	KafkaUsernameEnv   string   `json:"kafka_username_env"`
	KafkaPasswordEnv   string   `json:"kafka_password_env"`
	SQSQueueURL        string   `json:"sqs_queue_url"`
	SQSGroupID         string   `json:"sqs_group_id"`
	SNSTopicARN        string   `json:"sns_topic_arn"`
	SNSGroupID         string   `json:"sns_group_id"`
	SNSMaxMessageBytes int      `json:"sns_max_message_bytes"`
	PubSubTopic        string   `json:"pubsub_topic"`
}

var (
	kafkaTopic  = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,249}$`)
	sqsURL      = regexp.MustCompile(`^https://sqs\.([a-z]{2}(-[a-z]+)+-[0-9]+)\.amazonaws\.com(\.cn)?/[0-9]{12}/([a-zA-Z0-9_-]+(\.fifo)?)$`)
	awsGroup    = regexp.MustCompile(`^[[:graph:]]{1,128}$`)
	pubsubTopic = regexp.MustCompile(`^projects/([a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]+)/topics/[a-zA-Z][a-zA-Z0-9._~+-]{2,254}$`)
)

func (b BrokerConfig) matchesKind(kind string) bool {
	if kind != "kafka" && (b.KafkaBrokers != nil || b.KafkaTopic != "" || b.KafkaUsernameEnv != "" || b.KafkaPasswordEnv != "") {
		return false
	}
	if kind != "sqs" && (b.SQSQueueURL != "" || b.SQSGroupID != "") {
		return false
	}
	if kind != "sns" && (b.SNSTopicARN != "" || b.SNSGroupID != "" || b.SNSMaxMessageBytes != 0) {
		return false
	}
	return kind == "pubsub" || b.PubSubTopic == ""
}

func newBroker(ctx context.Context, d Destination) (Sender, error) {
	switch d.Kind {
	case "kafka":
		if len(d.KafkaBrokers) == 0 || !kafkaTopic.MatchString(d.KafkaTopic) || d.KafkaTopic == "." || d.KafkaTopic == ".." {
			return nil, errors.New("specify Kafka brokers and a valid topic")
		}
		for _, broker := range d.KafkaBrokers {
			host, port, err := net.SplitHostPort(broker)
			n, perr := strconv.ParseUint(port, 10, 16)
			if err != nil || host == "" || strings.ContainsAny(host, "/ @\t\n") || perr != nil || n == 0 {
				return nil, errors.New("use host:port Kafka brokers")
			}
		}
		opts := []kgo.Opt{
			kgo.SeedBrokers(d.KafkaBrokers...), kgo.DialTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}),
			kgo.RequiredAcks(kgo.AllISRAcks()), kgo.AllowIdempotentProduceCancellation(),
		}
		if d.KafkaUsernameEnv != "" || d.KafkaPasswordEnv != "" {
			auth := scram.Auth{User: os.Getenv(d.KafkaUsernameEnv), Pass: os.Getenv(d.KafkaPasswordEnv)}
			if auth.User == "" || auth.Pass == "" {
				return nil, errors.New("set both Kafka SCRAM credentials")
			}
			opts = append(opts, kgo.SASL(auth.AsSha512Mechanism()))
		}
		client, err := kgo.NewClient(opts...)
		if err != nil {
			return nil, err
		}
		return &kafkaSender{client, d.KafkaTopic}, nil
	case "sqs":
		match := sqsURL.FindStringSubmatch(d.SQSQueueURL)
		// The regional hostname determines the SDK signing region and partition.
		if match == nil || len(match[4]) > 80 || strings.HasPrefix(match[1], "cn-") != (match[3] == ".cn") {
			return nil, errors.New("specify a regional AWS SQS queue URL")
		}
		if strings.HasSuffix(d.SQSQueueURL, ".fifo") != (d.SQSGroupID != "") || (d.SQSGroupID != "" && !awsGroup.MatchString(d.SQSGroupID)) {
			return nil, errors.New("specify a regional SQS URL and a group ID for FIFO queues only")
		}
		cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(match[1]))
		if err != nil {
			return nil, err
		}
		// An endpoint override outside the bound queue configuration must
		// not change the receiver of messages already on disk.
		publisher := sqs.NewFromConfig(cfg, func(o *sqs.Options) {
			o.BaseEndpoint = nil
			o.HTTPClient = &http.Client{
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			}
		})
		return &sqsSender{publisher, d.SQSQueueURL, d.SQSGroupID}, nil
	case "sns":
		return newSNSSender(ctx, d, nil)
	case "pubsub":
		if !pubsubTopic.MatchString(d.PubSubTopic) {
			return nil, errors.New("specify projects/PROJECT/topics/TOPIC")
		}
		// Token refresh uses the lifetime context, not a per-delivery context.
		ctx = context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Timeout: 10 * time.Second})
		client, err := google.DefaultClient(ctx, "https://www.googleapis.com/auth/pubsub")
		if err != nil {
			return nil, err
		}
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &pubsubSender{client, d.PubSubTopic}, nil
	}
	return nil, errors.New("unknown broker kind")
}

type kafkaSender struct {
	client interface {
		ProduceSync(context.Context, ...*kgo.Record) kgo.ProduceResults
		Close()
	}
	topic string
}

func (s *kafkaSender) Close() { s.client.Close() }
func (s *kafkaSender) Send(ctx context.Context, id string, body []byte) error {
	return s.client.ProduceSync(ctx, &kgo.Record{Topic: s.topic, Key: []byte(id), Value: body}).FirstErr()
}

type sqsSender struct {
	client     *sqs.Client
	url, group string
}

func (s *sqsSender) Close() {}
func (s *sqsSender) Send(ctx context.Context, id string, body []byte) error {
	input := &sqs.SendMessageInput{
		QueueUrl: aws.String(s.url), MessageBody: aws.String(string(body)),
		MessageAttributes: map[string]types.MessageAttributeValue{
			"event_id": {DataType: aws.String("String"), StringValue: aws.String(id)},
		},
	}
	if s.group != "" {
		input.MessageGroupId = aws.String(s.group)
		input.MessageDeduplicationId = aws.String(id)
	}
	result, err := s.client.SendMessage(ctx, input)
	if err != nil {
		return err
	}
	if result == nil || aws.ToString(result.MessageId) == "" {
		return errors.New("SQS did not acknowledge message")
	}
	return nil
}

type pubsubSender struct {
	client *http.Client
	topic  string
}

func (s *pubsubSender) Close() { s.client.CloseIdleConnections() }
func (s *pubsubSender) Send(ctx context.Context, id string, body []byte) error {
	// encoding/json encodes []byte as base64 for the Pub/Sub data field.
	data, err := json.Marshal(map[string]any{"messages": []any{map[string]any{
		"data": body, "attributes": map[string]string{"event_id": id},
	}}})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://pubsub.googleapis.com/v1/"+s.topic+":publish", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var result struct {
		MessageIDs []string `json:"messageIds"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&result) != nil || len(result.MessageIDs) != 1 || result.MessageIDs[0] == "" {
		return errors.New("Pub/Sub did not acknowledge message")
	}
	return nil
}
