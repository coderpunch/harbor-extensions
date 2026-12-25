// SPDX-License-Identifier: Apache-2.0

package cpaudit

import "github.com/prometheus/client_golang/prometheus"

// Use the existing Core metrics registry. No resource names, user IDs,
// collector URLs or error messages go into labels.
func (e *exporter) metrics() []prometheus.Collector {
	var list []prometheus.Collector
	counter := func(name, help string, read func() uint64) {
		list = append(list, prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: name, Help: help,
		}, func() float64 { return float64(read()) }))
	}
	if e.otlp != nil || e.cfg.Durable {
		counter("audit_log_otlp_dropped_total", "Audit records lost to OTLP queue overflow, rejection or unconfirmed delivery.", func() uint64 {
			return e.dropped.Load() + e.rejected.Load()
		})
		counter("audit_log_otlp_delivered_total", "Audit records acknowledged by the OTLP destination.", e.delivered.Load)
		counter("audit_log_otlp_retries_total", "Additional OTLP batch requests after transient delivery failures.", e.retries.Load)
		gauge := func(name, help string, read func() uint64) {
			list = append(list, prometheus.NewGaugeFunc(prometheus.GaugeOpts{
				Name: name, Help: help,
			}, func() float64 { return float64(read()) }))
		}
		if e.cfg.Durable {
			gauge("audit_log_otlp_queue_length", "Committed audit records awaiting acknowledgement, including the in-flight batch.", e.pending.Load)
			gauge("audit_log_otlp_blocked", "Delivery paused after rejection or a sequence gap.", e.blocked.Load)
			gauge("audit_log_otlp_gap", "A pending sequence is missing from the retained audit journal.", e.gap.Load)
			counter("audit_log_otlp_storage_errors_total", "Audit journal read, acknowledgement or configuration failures.", e.dbErrors.Load)
		} else {
			gauge("audit_log_otlp_queue_length", "Audit records queued for OTLP, excluding the in-flight batch.", func() uint64 { return uint64(len(e.otlp)) })
		}
	}
	if e.stdout != nil {
		counter("audit_log_json_dropped_total", "Audit records lost to JSON queue overflow or output failures.", func() uint64 {
			return e.jsonDrops.Load() + e.jsonErrors.Load()
		})
	}
	return list
}

func (e *exporter) registerMetrics() {
	prometheus.MustRegister(e.metrics()...)
}
