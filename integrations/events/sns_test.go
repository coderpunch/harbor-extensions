package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testSNSARN = "arn:aws:sns:us-east-1:123456789012:harbor"

func snsFixture(t *testing.T) {
	t.Helper()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "credentials"))
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "fixture")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fixture")
	t.Setenv("AWS_SESSION_TOKEN", "fixture")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ENDPOINT_URL", "https://invalid.example.org")
	t.Setenv("AWS_ENDPOINT_URL_SNS", "https://invalid.example.org")
	t.Setenv("AWS_REGION", "us-west-2")
	t.Setenv("AWS_USE_FIPS_ENDPOINT", "false")
	t.Setenv("AWS_USE_DUALSTACK_ENDPOINT", "false")
	t.Setenv("AWS_MAX_ATTEMPTS", "1")
}

func TestSNSConfiguration(t *testing.T) {
	snsFixture(t)
	for _, invalid := range []string{
		"", "https://sns.us-east-1.amazonaws.com", "+1234567890",
		"arn:aws:sqs:us-east-1:123456789012:queue",
		"arn:aws:sns:us-east-1:123:invalid",
		"arn:aws:sns:us-east-1:123456789012:endpoint/GCM/app/device",
		"arn:aws:sns:us-east-1:123456789012:topic:subscription",
		"arn:aws:sns:us-east-1.example.org:123456789012:test",
		"arn:aws:sns:us-gov-east-1:123456789012:test",
		"arn:aws:sns:cn-north-1:123456789012:test",
		"arn:aws-cn:sns:us-east-1:123456789012:test",
		"arn:aws-us-gov:sns:us-east-1:123456789012:test",
		testSNSARN + "/path", testSNSARN + "?redirect", testSNSARN + " ",
		testSNSARN + strings.Repeat("a", 251), testSNSARN + ".fifo",
	} {
		d := Destination{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: invalid}}
		if _, err := newSender(t.Context(), d); err == nil {
			t.Errorf("accepted invalid topic %q", invalid)
		}
	}
	for _, d := range []Destination{
		{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN, SNSGroupID: "wrong"}},
		{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN + ".fifo", SNSGroupID: "no spaces"}},
		{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN + ".fifo", SNSGroupID: strings.Repeat("x", 129)}},
		{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN, SNSMaxMessageBytes: 1023}},
		{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN, SNSMaxMessageBytes: 1<<20 + 1}},
		{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN, PubSubTopic: "x"}},
		{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN}, HTTPConfig: HTTPConfig{URL: "https://invalid.example.org"}},
		{Kind: "webhook", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN}, HTTPConfig: HTTPConfig{URL: "https://invalid.example.org"}},
		{Kind: "sqs", BrokerConfig: BrokerConfig{SNSGroupID: "x", SQSQueueURL: "https://sqs.us-east-1.amazonaws.com/123456789012/events"}},
	} {
		if _, err := newSender(t.Context(), d); err == nil {
			t.Errorf("accepted invalid destination %+v", d)
		}
	}
	s, err := newSender(t.Context(), Destination{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN}})
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}

func TestSNSPublish(t *testing.T) {
	snsFixture(t)
	for _, tc := range []struct{ topic, group, region, host string }{
		{testSNSARN, "", "us-east-1", "sns.us-east-1.amazonaws.com"},
		{testSNSARN + ".fifo", "harbor", "us-east-1", "sns.us-east-1.amazonaws.com"},
		{"arn:aws-cn:sns:cn-north-1:123456789012:harbor", "", "cn-north-1", "sns.cn-north-1.amazonaws.com.cn"},
		{"arn:aws-us-gov:sns:us-gov-west-1:123456789012:harbor", "", "us-gov-west-1", "sns.us-gov-west-1.amazonaws.com"},
	} {
		t.Run(tc.topic, func(t *testing.T) {
			id := fmt.Sprintf("%x", sha256.Sum256([]byte(push)))
			calls := 0
			st, ack := 200, "message-1"
			s, err := newSNSSender(t.Context(), Destination{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: tc.topic, SNSGroupID: tc.group}}, brokerTransport(func(r *http.Request) (*http.Response, error) {
				calls++
				defer r.Body.Close()
				if r.Method != "POST" || r.URL.Host != tc.host || r.URL.Scheme != "https" || r.URL.RawQuery != "" || (r.Host != "" && r.Host != tc.host) {
					t.Fatal("unexpected SNS host, scheme or method", r.URL)
				}
				auth := r.Header.Get("Authorization")
				if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 ") || !strings.Contains(auth, "/"+tc.region+"/sns/aws4_request") || r.Header.Get("X-Amz-Security-Token") != "fixture" {
					t.Fatal("wrong SNS signing scope")
				}
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				want := map[string]string{
					"Action": "Publish", "TopicArn": tc.topic, "Message": push,
					"MessageAttributes.entry.1.Name":              "event_id",
					"MessageAttributes.entry.1.Value.DataType":    "String",
					"MessageAttributes.entry.1.Value.StringValue": id,
				}
				if tc.group != "" {
					want["MessageGroupId"] = tc.group
					want["MessageDeduplicationId"] = id
				} else if r.Form.Has("MessageGroupId") || r.Form.Has("MessageDeduplicationId") {
					t.Fatal("FIFO fields sent to standard topic")
				}
				if r.Form.Has("TargetArn") || r.Form.Has("PhoneNumber") || r.Form.Has("MessageStructure") {
					t.Fatal("unexpected SNS routing")
				}
				for k, v := range want {
					if r.Form.Get(k) != v {
						t.Errorf("incorrect field %s", k)
					}
				}
				response := "<PublishResponse><PublishResult><MessageId>" + ack + "</MessageId></PublishResult></PublishResponse>"
				headers := make(http.Header)
				headers.Set("Content-Type", "text/xml")
				headers.Set("Location", "https://invalid.example.org")
				return &http.Response{StatusCode: st, Body: io.NopCloser(strings.NewReader(response)), Header: headers}, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			if err = s.Send(t.Context(), id, []byte(push)); err != nil {
				t.Fatal(err)
			}
			ack = ""
			if s.Send(t.Context(), id, []byte(push)) == nil {
				t.Fatal("accepted missing SNS acknowledgment")
			}
			st, ack = 307, "redirect"
			if s.Send(t.Context(), id, []byte(push)) == nil || calls != 3 {
				t.Fatal("accepted or followed redirect")
			}
		})
	}
}

func TestSNSMessageLimits(t *testing.T) {
	for _, limit := range []int{0, 1024, 1 << 20} {
		d := Destination{Name: "sns", Kind: "sns", Types: []string{"PUSH_ARTIFACT"}, BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN, SNSMaxMessageBytes: limit}}
		q, err := openQueue(filepath.Join(t.TempDir(), "events.db"), 8<<20, []Destination{{Name: "hook", Kind: "webhook"}, d})
		if err != nil {
			t.Fatal(err)
		}
		h := handler(token, "", []Destination{{Name: "hook", Kind: "webhook"}, d}, q)
		maxBytes := limit
		if maxBytes == 0 {
			maxBytes = 256 << 10
		}
		bodyLimit := min(maxBody, maxBytes-78)
		body := push + strings.Repeat(" ", bodyLimit-len(push))
		for _, tc := range []struct {
			msg    string
			status int
			copies int
		}{
			{body + " ", 413, 0},
			{strings.Replace(push, "demo", "\xff", 1), 400, 0},
			{body, 202, 2},
			{strings.Replace(body, "PUSH_ARTIFACT", "PULL_ARTIFACT", 1), 202, 1},
		} {
			before, err := q.pendingBytes()
			if err != nil {
				t.Fatal(err)
			}
			w := incoming(h, "POST", "/events", "Bearer "+token, "application/json", tc.msg)
			if w.Code != tc.status {
				t.Fatalf("got %d, want %d", w.Code, tc.status)
			}
			after, err := q.pendingBytes()
			if err != nil || after-before != uint64((len(tc.msg)+17)*tc.copies) {
				t.Fatal("wrong queue accounting")
			}
		}
		if err := q.db.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSNSRedelivery(t *testing.T) {
	snsFixture(t)
	var attempts int
	var ids []string
	s, err := newSNSSender(t.Context(), Destination{Kind: "sns", BrokerConfig: BrokerConfig{SNSTopicARN: testSNSARN + ".fifo", SNSGroupID: "harbor"}}, brokerTransport(func(r *http.Request) (*http.Response, error) {
		defer r.Body.Close()
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		attempts++
		ids = append(ids, r.Form.Get("MessageDeduplicationId"))
		response := "<PublishResponse><PublishResult><MessageId>sent</MessageId></PublishResult></PublishResponse>"
		if attempts == 1 {
			response = "<PublishResponse/>"
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response)), Header: make(http.Header)}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	q, err := openQueue(filepath.Join(t.TempDir(), "events.db"), 1<<20, []Destination{{Name: "sns", Kind: "sns"}})
	if err != nil {
		t.Fatal(err)
	}
	defer q.db.Close()
	now := time.Now()
	if err := q.enqueue([]string{"sns"}, []byte(push), now); err != nil {
		t.Fatal(err)
	}
	for i, when := range []time.Time{now, now.Add(time.Hour)} {
		if ok, err := q.deliver(t.Context(), "sns", s, when); err != nil || !ok {
			t.Fatal("failed to attempt delivery", err)
		}
		if size, err := q.pendingBytes(); err != nil || (size == 0) != (i == 1) {
			t.Fatal("missing pending message or failed to drain")
		}
	}
	if len(ids) != 2 || ids[0] == "" || ids[0] != ids[1] {
		t.Fatal("expected stable FIFO deduplication ID")
	}
}
