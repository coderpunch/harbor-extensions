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
	if e.otlp != nil {
		counter("audit_log_otlp_dropped_total", "Audit records lost to OTLP queue overflow, rejection or unconfirmed delivery.", func() uint64 {
			return e.dropped.Load() + e.rejected.Load()
		})
		counter("audit_log_otlp_delivered_total", "Audit records acknowledged by the OTLP destination.", e.delivered.Load)
		counter("audit_log_otlp_retries_total", "Additional OTLP batch requests after transient delivery failures.", e.retries.Load)
		list = append(list, prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "audit_log_otlp_queue_length", Help: "Audit records queued for OTLP, excluding the in-flight batch.",
		}, func() float64 { return float64(len(e.otlp)) }))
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
