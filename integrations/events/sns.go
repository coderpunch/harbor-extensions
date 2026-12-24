package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/sns"
	"github.com/aws/aws-sdk-go-v2/service/sns/types"
)

var (
	snsRegion  = regexp.MustCompile(`^(us|eu|ap|sa|ca|me|af|il|mx|cn|us-gov)-[a-z]+-[1-9][0-9]?$`)
	snsAccount = regexp.MustCompile(`^[0-9]{12}$`)
	snsTopic   = regexp.MustCompile(`^[a-zA-Z0-9_-]+(\.fifo)?$`)
)

func (b BrokerConfig) snsBodyLimit() int {
	limit := b.SNSMaxMessageBytes
	if limit == 0 {
		limit = 256 << 10
	}
	// SNS counts the attribute name, type and value against MaximumMessageSize.
	return limit - len("event_id") - len("String") - 2*sha256.Size
}

type snsSender struct {
	client       *sns.Client
	http         *http.Client
	topic, group string
}

func newSNSSender(ctx context.Context, d Destination, transport http.RoundTripper) (*snsSender, error) {
	topic, err := arn.Parse(d.SNSTopicARN)
	if err != nil || topic.Service != "sns" || !snsAccount.MatchString(topic.AccountID) ||
		!snsRegion.MatchString(topic.Region) || len(topic.Resource) > 256 || !snsTopic.MatchString(topic.Resource) {
		return nil, errors.New("specify a regional AWS SNS topic ARN")
	}
	partition := "aws"
	switch {
	case strings.HasPrefix(topic.Region, "cn-"):
		partition = "aws-cn"
	case strings.HasPrefix(topic.Region, "us-gov-"):
		partition = "aws-us-gov"
	}
	if topic.Partition != partition {
		return nil, errors.New("SNS topic partition and region disagree")
	}
	if strings.HasSuffix(topic.Resource, ".fifo") != (d.SNSGroupID != "") || (d.SNSGroupID != "" && !awsGroup.MatchString(d.SNSGroupID)) {
		return nil, errors.New("supply an SNS group ID for FIFO topics only")
	}
	if n := d.SNSMaxMessageBytes; n != 0 && (n < 1024 || n > 1<<20) {
		return nil, errors.New("SNS topic size must be 1024 to 1048576 bytes")
	}
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(topic.Region))
	if err != nil {
		return nil, err
	}
	// Keep credential discovery separate from the publisher. Use the SDK's
	// regional endpoint even if a shared profile supplies an endpoint URL.
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	publisher := sns.NewFromConfig(cfg, func(o *sns.Options) {
		o.BaseEndpoint = nil
		o.HTTPClient = client
	})
	return &snsSender{publisher, client, d.SNSTopicARN, d.SNSGroupID}, nil
}

func (s *snsSender) Close() { s.http.CloseIdleConnections() }

func (s *snsSender) Send(ctx context.Context, id string, body []byte) error {
	input := &sns.PublishInput{
		TopicArn: aws.String(s.topic),
		Message:  aws.String(string(body)),
		MessageAttributes: map[string]types.MessageAttributeValue{
			"event_id": {DataType: aws.String("String"), StringValue: aws.String(id)},
		},
	}
	if s.group != "" {
		input.MessageGroupId = aws.String(s.group)
		input.MessageDeduplicationId = aws.String(id)
	}
	result, err := s.client.Publish(ctx, input)
	if err != nil {
		return err
	}
	if result == nil || strings.TrimSpace(aws.ToString(result.MessageId)) == "" {
		return errors.New("SNS did not acknowledge message")
	}
	return nil
}
