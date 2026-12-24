// SPDX-License-Identifier: Apache-2.0

package cpdatabase

import (
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	collector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	metric "go.opentelemetry.io/proto/otlp/metrics/v1"
	"google.golang.org/protobuf/proto"
)

func TestTelemetryControls(t *testing.T) {
	t.Setenv("HARBOR_PGX_METRICS_URL", "")
	if m, err := NewPoolMonitor("default"); m != nil || err != nil {
		t.Fatal("disabled monitor started")
	}
	for _, bad := range []string{"http://collector/v1/metrics", "https:///no-host", "https://token@collector/", "https://collector/?secret=value"} {
		t.Setenv("HARBOR_PGX_METRICS_URL", bad)
		if _, err := NewPoolMonitor("default"); err == nil {
			t.Error("unsafe endpoint accepted")
		}
	}
	t.Setenv("HARBOR_PGX_METRICS_URL", "https://collector/v1/metrics")
	for _, bad := range []string{"10ms", "0", "1d", "5h"} {
		t.Setenv("HARBOR_PGX_METRICS_INTERVAL", bad)
		if _, err := NewPoolMonitor("default"); err == nil {
			t.Error("bad interval accepted")
		}
	}
}

func TestPoolExport(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/v1/metrics" || r.Header.Get("Content-Type") != "application/x-protobuf" {
			t.Error("invalid OTLP request")
		}
		expected := "Bearer rotation"
		if n == 1 {
			expected = "Bearer original"
		}
		if r.Header.Get("Authorization") != expected {
			t.Error("missing or stale bearer token")
		}
		body, err := io.ReadAll(r.Body)
		var wire collector.ExportMetricsServiceRequest
		if err != nil || proto.Unmarshal(body, &wire) != nil || len(wire.ResourceMetrics) != 1 {
			t.Error("OTLP decode failed")
			return
		}
		attrs := wire.ResourceMetrics[0].Resource.Attributes
		if attrs[0].GetValue().GetStringValue() != "harbor-test" || attrs[2].GetValue().GetStringValue() != "default" {
			t.Error("missing service or pool label")
		}
		metrics := wire.ResourceMetrics[0].ScopeMetrics[0].Metrics
		if len(metrics) != 9 {
			t.Error("wrong number of metrics")
		}
		indexed := map[string]*metric.Metric{}
		for _, m := range metrics {
			indexed[m.Name] = m
		}
		used := indexed["harbor.pgx.pool.in_use"].GetGauge().GetDataPoints()
		wait := indexed["harbor.pgx.pool.wait_duration"].GetSum()
		if len(used) != 1 || used[0].GetAsInt() != 3 || !wait.GetIsMonotonic() ||
			wait.GetAggregationTemporality() != metric.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE ||
			wait.GetDataPoints()[0].GetAsInt() != 123 || wait.GetDataPoints()[0].GetStartTimeUnixNano() == 0 {
			t.Error("invalid gauge or counter")
		}
		if n == 2 {
			reply, _ := proto.Marshal(&collector.ExportMetricsServiceResponse{PartialSuccess: &collector.ExportMetricsPartialSuccess{RejectedDataPoints: 1, ErrorMessage: "redacted"}})
			_, _ = w.Write(reply)
		}
		if n == 3 {
			http.Redirect(w, r, "/other", http.StatusTemporaryRedirect)
		}
	}))
	defer server.Close()
	path := t.TempDir() + "/token"
	t.Setenv("HARBOR_PGX_METRICS_URL", server.URL+"/v1/metrics")
	t.Setenv("HARBOR_PGX_METRICS_BEARER_FILE", path)
	t.Setenv("OTEL_SERVICE_NAME", "harbor-test")
	m, err := NewPoolMonitor("default")
	if err != nil {
		t.Fatal(err)
	}
	m.client.Transport = server.Client().Transport
	stats := sql.DBStats{OpenConnections: 5, InUse: 3, Idle: 2, WaitDuration: 123 * time.Nanosecond}
	if err := m.export(t.Context(), stats); err == nil {
		t.Fatal("missing credential accepted")
	}
	for i, token := range []string{"original", "rotation", "rotation"} {
		if err := os.WriteFile(path, []byte(token+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		err := m.export(t.Context(), stats)
		if i == 0 && err != nil || i != 0 && err == nil {
			t.Fatalf("unexpected result %d: %v", i, err)
		}
		if err != nil && strings.Contains(err.Error(), "redacted") {
			t.Fatal("collector content in error")
		}
	}
	if calls.Load() != 3 {
		t.Fatal("unexpected request count (redirect followed or missing token ignored)")
	}
}
