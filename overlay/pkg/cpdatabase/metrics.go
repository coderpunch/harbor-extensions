// SPDX-License-Identifier: Apache-2.0

package cpdatabase

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	collector "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	common "go.opentelemetry.io/proto/otlp/common/v1"
	metric "go.opentelemetry.io/proto/otlp/metrics/v1"
	resource "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

// PoolMonitor exports only numeric database/sql stats and process identity.
// Harbor uses database/sql for pooling pgx connections, not pgxpool.Pool.
type PoolMonitor struct {
	endpoint  string
	tokenFile string
	interval  time.Duration
	client    *http.Client
	resource  *resource.Resource
	start     uint64
}

func attr(k, v string) *common.KeyValue {
	return &common.KeyValue{Key: k, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: v}}}
}

// NewPoolMonitor is called before registering a pool. A nil result disables
// telemetry without changing the existing connection path.
func NewPoolMonitor(alias string) (*PoolMonitor, error) {
	raw := os.Getenv("HARBOR_PGX_METRICS_URL")
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("HARBOR_PGX_METRICS_URL must be an HTTPS URL without credentials, query or fragment")
	}
	interval := 30 * time.Second
	if value, present := os.LookupEnv("HARBOR_PGX_METRICS_INTERVAL"); present {
		interval, err = time.ParseDuration(value)
		if err != nil || interval < time.Second || interval > time.Hour {
			return nil, errors.New("HARBOR_PGX_METRICS_INTERVAL must be between 1s and 1h")
		}
	}
	service := os.Getenv("OTEL_SERVICE_NAME")
	if service == "" {
		service = filepath.Base(os.Args[0])
	}
	instance, _ := os.Hostname()
	return &PoolMonitor{
		endpoint: raw, tokenFile: os.Getenv("HARBOR_PGX_METRICS_BEARER_FILE"),
		interval: interval,
		client:   &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		start:    uint64(time.Now().UnixNano()),
		resource: &resource.Resource{Attributes: []*common.KeyValue{
			attr("service.name", service), attr("service.instance.id", instance), attr("db.client.connection.pool.name", alias),
		}},
	}, nil
}

// Run samples the process-lifetime ORM pool on one worker. A slow or
// unreachable collector can delay a sample but never blocks a SQL request.
func (m *PoolMonitor) Run(ctx context.Context, db *sql.DB) {
	tick := time.NewTicker(m.interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := m.export(ctx, db.Stats()); err != nil && ctx.Err() == nil {
				log.Printf("Harbor pgx telemetry: %v", err)
			}
		}
	}
}

func (m *PoolMonitor) snapshot(s sql.DBStats, now uint64) *collector.ExportMetricsServiceRequest {
	scope := &metric.ScopeMetrics{Scope: &common.InstrumentationScope{Name: "coderpunch.harbor.pgx"}}
	for _, sample := range []struct {
		name, unit string
		value      int64
		counter    bool
	}{
		{"limit", "{connection}", int64(s.MaxOpenConnections), false},
		{"open", "{connection}", int64(s.OpenConnections), false},
		{"in_use", "{connection}", int64(s.InUse), false},
		{"idle", "{connection}", int64(s.Idle), false},
		{"wait_count", "{wait}", s.WaitCount, true},
		{"wait_duration", "ns", s.WaitDuration.Nanoseconds(), true},
		{"closed_max_idle", "{connection}", s.MaxIdleClosed, true},
		{"closed_idle_timeout", "{connection}", s.MaxIdleTimeClosed, true},
		{"closed_lifetime", "{connection}", s.MaxLifetimeClosed, true},
	} {
		pt := &metric.NumberDataPoint{TimeUnixNano: now, Value: &metric.NumberDataPoint_AsInt{AsInt: sample.value}}
		item := &metric.Metric{Name: "harbor.pgx.pool." + sample.name, Unit: sample.unit}
		if sample.counter {
			pt.StartTimeUnixNano = m.start
			item.Data = &metric.Metric_Sum{Sum: &metric.Sum{DataPoints: []*metric.NumberDataPoint{pt},
				IsMonotonic: true, AggregationTemporality: metric.AggregationTemporality_AGGREGATION_TEMPORALITY_CUMULATIVE}}
		} else {
			item.Data = &metric.Metric_Gauge{Gauge: &metric.Gauge{DataPoints: []*metric.NumberDataPoint{pt}}}
		}
		scope.Metrics = append(scope.Metrics, item)
	}
	return &collector.ExportMetricsServiceRequest{ResourceMetrics: []*metric.ResourceMetrics{{
		Resource: m.resource, ScopeMetrics: []*metric.ScopeMetrics{scope},
	}}}
}

func (m *PoolMonitor) export(ctx context.Context, s sql.DBStats) error {
	body, err := proto.Marshal(m.snapshot(s, uint64(time.Now().UnixNano())))
	if err != nil {
		return errors.New("could not encode pool metrics")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid OTLP request")
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	if m.tokenFile != "" {
		// Re-read the mounted token so credential rotations do not require restarts.
		raw, err := os.ReadFile(m.tokenFile)
		token := strings.TrimSpace(string(raw))
		if err != nil || token == "" || strings.ContainsAny(token, "\r\n") {
			return errors.New("missing or invalid OTLP bearer token")
		}
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := m.client.Do(req)
	if err != nil {
		return errors.New("OTLP connection failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OTLP collector returned HTTP %d", resp.StatusCode)
	}
	response, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	var ack collector.ExportMetricsServiceResponse
	if err != nil || len(response) > 65536 || proto.Unmarshal(response, &ack) != nil {
		return errors.New("invalid OTLP acknowledgement")
	}
	if n := ack.GetPartialSuccess().GetRejectedDataPoints(); n > 0 {
		return fmt.Errorf("OTLP collector rejected %d data points", n)
	}
	return nil
}
