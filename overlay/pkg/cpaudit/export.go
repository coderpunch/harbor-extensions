// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/goharbor/harbor/src/pkg/auditext/model"
)

type exporter struct {
	cfg     config
	trusted []netip.Prefix
	queue   chan record
	dropped atomic.Uint64
	client  *http.Client
	auth    string
	stdout  io.Writer
}

// Explicit allowlist. Harbor's Payload and OperationDescription can contain
// credentials and must not be included in either export.
type record struct {
	Time       time.Time `json:"time"`
	Event      string    `json:"harbor_event"`
	Username   string    `json:"username"`
	Project    int64     `json:"project_id"`
	Resource   string    `json:"resource"`
	Successful bool      `json:"successful"`
	peer
}

// Observe receives a resolved event after Harbor's native filtering, before
// its syslog and DB sinks. Do not retain the context or model on the queue.
func Observe(ctx context.Context, a *model.AuditLogExt) *model.AuditLogExt {
	if active == nil {
		return a
	}
	return active.observe(ctx, a)
}

func (e *exporter) observe(ctx context.Context, a *model.AuditLogExt) *model.AuditLogExt {
	event := a.Operation + "_" + a.ResourceType
	if len(e.cfg.Events) > 0 && !slices.Contains(e.cfg.Events, event) {
		return a
	}
	client, _ := ctx.Value(clientKey{}).(peer)
	if e.queue != nil {
		r := record{
			Event: event, Time: a.OpTime.UTC(), Username: clean(a.Username, 255), Project: a.ProjectID,
			Resource: clean(a.Resource, 1024), Successful: a.IsSuccessful, peer: client,
		}
		if r.Time.IsZero() {
			r.Time = time.Now().UTC()
		}
		select {
		case e.queue <- r:
		default:
			e.dropped.Add(1)
		}
	}
	if e.cfg.Enrich && client != (peer{}) {
		// Harbor 2.16 op_desc is VARCHAR(1024). Never lose a native event to
		// metadata overflow. Prefer the peer address if the agent won't fit.
		for _, data := range []peer{client, {IP: client.IP}} {
			if data == (peer{}) {
				continue
			}
			suffix, _ := json.Marshal(data)
			if len(a.OperationDescription)+1+len(suffix) <= 1024 {
				enriched := *a
				enriched.OperationDescription += " " + string(suffix)
				return &enriched
			}
		}
	}
	return a
}

func (e *exporter) run() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	var rejected, writeErrors uint64
	encoder := json.NewEncoder(e.stdout)
	for {
		select {
		case <-ticker.C:
			if n := e.dropped.Swap(0); n+rejected+writeErrors > 0 {
				log.Printf("Harbor audit export in the last minute: %d queue drops, %d unconfirmed OTLP records, %d JSON write errors", n, rejected, writeErrors)
				rejected, writeErrors = 0, 0
			}
		case first := <-e.queue:
			batch := []record{first}
			// This worker is the sole consumer. Drain the current burst without waiting.
			for len(batch) < 64 && len(e.queue) > 0 {
				batch = append(batch, <-e.queue)
			}
			if e.stdout != nil {
				for _, r := range batch {
					if encoder.Encode(r) != nil {
						writeErrors++
					}
				}
			}
			if e.client != nil {
				rejected += e.send(batch)
			}
		}
	}
}
