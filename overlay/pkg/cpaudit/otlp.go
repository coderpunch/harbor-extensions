// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	collector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	logs "go.opentelemetry.io/proto/otlp/logs/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

func text(key, value string) *common.KeyValue {
	return &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: value}}}
}

func marshal(records []record) ([]byte, error) {
	scope := &logs.ScopeLogs{Scope: &common.InstrumentationScope{Name: "coderpunch.harbor.audit"}}
	for _, r := range records {
		entry := &logs.LogRecord{
			EventName:            r.Event,
			TimeUnixNano:         uint64(r.Time.UnixNano()),
			ObservedTimeUnixNano: uint64(time.Now().UnixNano()),
			Body:                 &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: r.Event}},
			SeverityNumber:       logs.SeverityNumber_SEVERITY_NUMBER_INFO,
			Attributes: []*common.KeyValue{
				text("harbor.audit.operation", r.Operation),
				text("harbor.audit.resource.type", r.ResourceType),
				text("harbor.audit.resource.name", r.Resource),
				text("harbor.resource", r.Resource),
				{Key: "harbor.project.id", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: r.Project}}},
				{Key: "harbor.success", Value: &common.AnyValue{Value: &common.AnyValue_BoolValue{BoolValue: r.Successful}}},
			},
		}
		if id := r.journal; id != nil {
			// Persist both clocks. Replaying a committed event must reproduce
			// the same projected bytes, even after a different replica takes over.
			entry.ObservedTimeUnixNano = uint64(id.observed.UnixNano())
			entry.Attributes = append(entry.Attributes,
				text("harbor.audit.stream_id", id.stream),
				&common.KeyValue{Key: "harbor.audit.sequence", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: id.sequence}}},
				&common.KeyValue{Key: "harbor.audit.source_id", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: id.source}}},
			)
			if id.action != "" {
				entry.Attributes = append(entry.Attributes, text("harbor.audit.action", id.action), text("harbor.audit.scope_hash", id.scope))
			}
		}
		if r.UserHash != "" {
			entry.Attributes = append(entry.Attributes, text("user.hash", r.UserHash))
		} else if r.Username != "" {
			entry.Attributes = append(entry.Attributes, text("user.name", r.Username))
		}
		outcome := "success"
		if !r.Successful {
			outcome = "failure"
			entry.SeverityNumber = logs.SeverityNumber_SEVERITY_NUMBER_WARN
		}
		entry.Attributes = append(entry.Attributes, text("harbor.audit.outcome", outcome))
		if r.IP != "" {
			entry.Attributes = append(entry.Attributes, text("client.address", r.IP))
		}
		if r.Agent != "" {
			entry.Attributes = append(entry.Attributes, text("user_agent.original", r.Agent))
		}
		scope.LogRecords = append(scope.LogRecords, entry)
	}
	return proto.Marshal(&collector.ExportLogsServiceRequest{ResourceLogs: []*logs.ResourceLogs{{
		Resource:  &resource.Resource{Attributes: []*common.KeyValue{text("service.name", "harbor-core")}},
		ScopeLogs: []*logs.ScopeLogs{scope},
	}}})
}

const retryWindow = 2 * time.Minute

// retryAfter returns the minimum collector-requested delay. Saturate large
// values at our total budget to avoid overflow or premature retransmission.
func retryAfter(header string) time.Duration {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0
	}
	if strings.Trim(header, "0123456789") == "" {
		n, err := strconv.ParseUint(header, 10, 64)
		if err != nil || n >= uint64(retryWindow/time.Second) {
			return retryWindow
		}
		return time.Duration(n) * time.Second
	}
	if when, err := http.ParseTime(header); err == nil {
		return max(0, time.Until(when))
	}
	return 0
}

// Return the final count of unconfirmed records. A batch is serialized only
// once, including its observation timestamps. Never retry JSON or Harbor's
// database/syslog call, and never expose the destination or its responses.
func (e *exporter) send(batch []record) uint64 {
	n := uint64(len(batch))
	body, err := marshal(batch)
	if err != nil {
		return n
	}
	ctx, cancel := context.WithTimeout(context.Background(), retryWindow)
	defer cancel()
	end, _ := ctx.Deadline()
	backoff := time.Second
	for {
		rejected, retry, minimum := e.post(ctx, body, n)
		if !retry {
			return rejected
		}
		// Exponential delay with jitter, respecting both forms of Retry-After.
		wait := max(minimum, backoff/2+rand.N(backoff/2))
		if wait >= time.Until(end) {
			return n
		}
		select {
		case <-ctx.Done():
			return n
		case <-time.After(wait):
		}
		if ctx.Err() != nil {
			return n
		}
		e.retries.Add(1)
		backoff = min(backoff*2, 16*time.Second)
	}
}

func (e *exporter) post(ctx context.Context, body []byte, n uint64) (rejected uint64, retry bool, minimum time.Duration) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return n, false, 0
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	if e.auth != "" {
		req.Header.Set("Authorization", e.auth)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		// Retry disconnects and timeouts. Repeating a failed trust check is
		// unhelpful. Never relax TLS verification after an error.
		var trust *tls.CertificateVerificationError
		return n, ctx.Err() == nil && !errors.As(err, &trust), 0
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return n, true, retryAfter(resp.Header.Get("Retry-After"))
	case http.StatusOK:
		// Partial success is final under OTLP. A malformed success could
		// already have been committed. Retrying it risks duplicating records.
		if e.cfg.Durable {
			// An empty protobuf is a valid success message. Do not let an
			// unrelated empty 200 advance the durable delivery cursor.
			media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
			if err != nil || media != "application/x-protobuf" || len(resp.Header.Values("Content-Type")) != 1 {
				return n, false, 0
			}
		}
	default:
		return n, false, 0
	}
	const limit = 65536
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var result collector.ExportLogsServiceResponse
	if err != nil || len(data) > limit || proto.Unmarshal(data, &result) != nil {
		return n, false, 0
	}
	lost := result.GetPartialSuccess().GetRejectedLogRecords()
	if lost < 0 || uint64(lost) > n {
		return n, false, 0
	}
	return uint64(lost), false, 0
}
