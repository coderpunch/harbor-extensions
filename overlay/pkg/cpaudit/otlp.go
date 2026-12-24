// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"bytes"
	"io"
	"net/http"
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
				text("user.name", r.Username),
				text("harbor.resource", r.Resource),
				{Key: "harbor.project.id", Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: r.Project}}},
				{Key: "harbor.success", Value: &common.AnyValue{Value: &common.AnyValue_BoolValue{BoolValue: r.Successful}}},
			},
		}
		if !r.Successful {
			entry.SeverityNumber = logs.SeverityNumber_SEVERITY_NUMBER_WARN
		}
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

// Return the count of unconfirmed records without logging request data,
// credentials, collector URLs or server-supplied error messages.
func (e *exporter) send(batch []record) uint64 {
	n := uint64(len(batch))
	body, err := marshal(batch)
	if err != nil {
		return n
	}
	req, err := http.NewRequest(http.MethodPost, e.cfg.Endpoint, bytes.NewReader(body))
	if err != nil {
		return n
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	if e.auth != "" {
		req.Header.Set("Authorization", e.auth)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return n
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return n
	}
	const limit = 65536
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var result collector.ExportLogsServiceResponse
	if err != nil || len(data) > limit || proto.Unmarshal(data, &result) != nil {
		return n
	}
	rejected := result.GetPartialSuccess().GetRejectedLogRecords()
	if rejected < 0 || uint64(rejected) > n {
		return n
	}
	return uint64(rejected)
}
