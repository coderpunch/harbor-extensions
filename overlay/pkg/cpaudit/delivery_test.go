// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	collector "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"

	"github.com/goharbor/harbor/src/pkg/auditext/model"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	defer req.Body.Close()
	return f(req)
}

func answer(status int, body []byte) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(bytes.NewReader(body)),
	}
}

func result(rejected int64) []byte {
	b, _ := proto.Marshal(&collector.ExportLogsServiceResponse{
		PartialSuccess: &collector.ExportLogsPartialSuccess{RejectedLogRecords: rejected},
	})
	return b
}

func readMetrics(t *testing.T, e *exporter) map[string]float64 {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(e.metrics()...)
	values, err := reg.Gather()
	require.NoError(t, err)
	out := make(map[string]float64)
	for _, family := range values {
		require.Len(t, family.Metric, 1)
		metric := family.Metric[0]
		require.Empty(t, metric.Label)
		out[family.GetName()] = metric.GetCounter().GetValue() + metric.GetGauge().GetValue()
	}
	return out
}

func TestCollectorRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, err := load(file(t, `{"otlp_base_url":"https://collector.example/tenant/","json_stdout":true}`))
		require.NoError(t, err)
		var out bytes.Buffer
		e.stdout = &out
		e.auth = "Bearer fixture"
		var first []byte
		var times []time.Time
		e.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
			require.Equal(t, "/tenant/v1/logs", req.URL.Path)
			require.Equal(t, e.auth, req.Header.Get("Authorization"))
			payload, err := io.ReadAll(req.Body)
			require.NoError(t, err)
			require.NotContains(t, string(payload), e.auth)
			times = append(times, time.Now())
			if len(times) == 1 {
				first = payload
				return nil, io.EOF // disconnect before a response
			}
			require.Equal(t, first, payload)
			switch len(times) {
			case 2:
				resp := answer(429, nil)
				resp.Header.Set("Retry-After", "5")
				return resp, nil
			case 3:
				resp := answer(503, nil)
				resp.Header.Set("Retry-After", time.Now().Add(10*time.Second).UTC().Format(http.TimeFormat))
				return resp, nil
			case 4:
				return answer(502, nil), nil
			case 5:
				return answer(504, nil), nil
			default:
				return answer(200, result(1)), nil
			}
		})
		for range 3 {
			entry := &model.AuditLogExt{Operation: "pull", ResourceType: "artifact", Resource: "acme/thing"}
			require.Same(t, entry, e.observe(t.Context(), entry))
		}
		require.Equal(t, 3., readMetrics(t, e)["audit_log_otlp_queue_length"])
		close(e.otlp)
		close(e.jsonQueue)
		e.runOTLP()
		e.runJSON()
		require.Len(t, times, 6)
		require.GreaterOrEqual(t, times[1].Sub(times[0]), 500*time.Millisecond)
		require.GreaterOrEqual(t, times[2].Sub(times[1]), 5*time.Second)
		require.GreaterOrEqual(t, times[3].Sub(times[2]), 9*time.Second)
		require.Equal(t, 3, strings.Count(out.String(), "\n"))
		require.Equal(t, map[string]float64{
			"audit_log_otlp_queue_length": 0, "audit_log_json_dropped_total": 0,
			"audit_log_otlp_retries_total": 5, "audit_log_otlp_delivered_total": 2,
			"audit_log_otlp_dropped_total": 1,
		}, readMetrics(t, e))
	})
}

func TestBoundedOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, err := load(file(t, `{"otlp_endpoint":"https://collector.example/logs"}`))
		require.NoError(t, err)
		started := time.Now()
		var calls uint64
		e.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
			calls++
			require.Less(t, time.Since(started), retryWindow)
			return answer(503, nil), nil
		})
		e.otlp = make(chan record, 1)
		for range 4 {
			e.observe(t.Context(), &model.AuditLogExt{Operation: "pull", ResourceType: "artifact"})
		}
		require.Equal(t, 3., readMetrics(t, e)["audit_log_otlp_dropped_total"])
		close(e.otlp)
		e.runOTLP()
		require.LessOrEqual(t, time.Since(started), 2*time.Minute)
		require.GreaterOrEqual(t, time.Since(started), retryWindow-16*time.Second)
		require.Less(t, calls, uint64(21))
		values := readMetrics(t, e)
		require.Equal(t, 4., values["audit_log_otlp_dropped_total"])
		require.Equal(t, float64(calls-1), values["audit_log_otlp_retries_total"])
		require.Zero(t, values["audit_log_otlp_delivered_total"])
		require.NotContains(t, values, "audit_log_json_dropped_total")
	})
}

func TestCollectorTimeoutAndIsolation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		e, err := load(file(t, `{"otlp_endpoint":"https://collector.example/v1/logs","json_stdout":true}`))
		require.NoError(t, err)
		var out bytes.Buffer
		e.stdout = &out
		e.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
			<-req.Context().Done()
			return nil, req.Context().Err()
		})
		go e.runJSON()
		go e.runOTLP()
		entry := &model.AuditLogExt{Operation: "pull", ResourceType: "artifact"}
		e.observe(t.Context(), entry)
		synctest.Wait()
		e.observe(t.Context(), entry)
		synctest.Wait()
		require.Equal(t, 2, strings.Count(out.String(), "\n"))
		require.Len(t, e.otlp, 1)
		time.Sleep(2 * retryWindow)
		synctest.Wait()
		require.Equal(t, uint64(2), e.rejected.Load())
		close(e.otlp)
		close(e.jsonQueue)
	})
}

func TestNoReplay(t *testing.T) {
	for _, tc := range []struct {
		status   int
		response []byte
		want     uint64
	}{
		{200, result(0), 0},
		{200, result(1), 1},
		{200, result(-1), 2},
		{200, result(3), 2},
		{200, []byte{255}, 2},
		{400, nil, 2}, {401, nil, 2}, {403, nil, 2}, {404, nil, 2}, {500, nil, 2},
		{429, nil, 2},
	} {
		e, err := load(file(t, `{"otlp_endpoint":"https://collector.example/custom"}`))
		require.NoError(t, err)
		calls := 0
		e.client.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
			calls++
			require.Equal(t, "/custom", req.URL.Path)
			r := answer(tc.status, tc.response)
			r.Header.Set("Retry-After", "999999999999999999999999999999999")
			return r, nil
		})
		require.Equal(t, tc.want, e.send(make([]record, 2)))
		require.Equal(t, 1, calls)
	}
	require.Zero(t, retryAfter("-2"))
	require.Zero(t, retryAfter("not a date"))
	require.Zero(t, retryAfter(time.Now().Add(-time.Minute).UTC().Format(http.TimeFormat)))
}

func TestUserPrivacy(t *testing.T) {
	t.Setenv("GDPR_AUDIT_LOGS", "true")
	e, err := load(file(t, `{"json_stdout":true,"pseudonymize":false,"enrich_description":true}`))
	require.NoError(t, err)
	req, err := http.NewRequest("GET", "https://harbor.example/", nil)
	require.NoError(t, err)
	req.RemoteAddr = "192.0.2.44:80"
	req.Header.Set("User-Agent", "user-client")
	in := &model.AuditLogExt{
		Operation: "create", ResourceType: "member", Resource: "other-user",
		Username: "private-user", OperationDescription: "sensitive", Payload: "secret",
	}
	require.Same(t, in, e.observe(e.withClient(req), in))
	item := <-e.jsonQueue
	require.Equal(t, fmt.Sprintf("%x", sha256.Sum256([]byte(in.Username))), item.UserHash)
	raw, err := json.Marshal(item)
	require.NoError(t, err)
	body, err := marshal([]record{item})
	require.NoError(t, err)
	for _, output := range [][]byte{raw, body} {
		for _, secret := range []string{"secret", "sensitive", "private-user", "other-user", "user-client", "192.0.2.44", "user.name", "username"} {
			require.NotContains(t, string(output), secret)
		}
	}
	var request collector.ExportLogsServiceRequest
	require.NoError(t, proto.Unmarshal(body, &request))
	attrs := map[string]string{}
	for _, attr := range request.ResourceLogs[0].ScopeLogs[0].LogRecords[0].Attributes {
		attrs[attr.GetKey()] = attr.GetValue().GetStringValue()
	}
	require.Equal(t, item.UserHash, attrs["user.hash"])
	require.Equal(t, "member", attrs["harbor.audit.resource.type"])
	require.Equal(t, "[redacted]", attrs["harbor.audit.resource.name"])
	require.Equal(t, "create", attrs["harbor.audit.operation"])
	require.Equal(t, "failure", attrs["harbor.audit.outcome"])
	t.Setenv("GDPR_AUDIT_LOGS", "invalid")
	_, err = load(file(t, `{"json_stdout":true}`))
	require.Error(t, err)
	t.Setenv("GDPR_AUDIT_LOGS", "false")
	e, err = load(file(t, `{"json_stdout":true,"pseudonymize":true}`))
	require.NoError(t, err)
	require.True(t, e.cfg.Pseudonymize)
}

func TestOTLPBaseConfiguration(t *testing.T) {
	for _, raw := range []string{
		`{"otlp_endpoint":"https://collector.example","otlp_base_url":"https://collector.example"}`,
		`{"otlp_base_url":"https://example.org/prefix?auth=secret"}`,
		`{"otlp_base_url":"https://user:pass@example.org"}`,
		`{"otlp_base_url":"http://collector.example"}`,
	} {
		_, err := load(file(t, raw))
		require.Error(t, err)
	}
}
