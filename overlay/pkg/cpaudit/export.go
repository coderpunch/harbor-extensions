// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/goharbor/harbor/src/pkg/auditext/model"
)

type exporter struct {
	cfg                                   config
	trusted                               []netip.Prefix
	otlp, jsonQueue                       chan record
	dropped, rejected, delivered, retries atomic.Uint64
	jsonDrops, jsonErrors                 atomic.Uint64
	pending, blocked, gap, dbErrors       atomic.Uint64
	client                                *http.Client
	auth                                  string
	stdout                                io.Writer
}

// Explicit allowlist. Harbor's Payload and OperationDescription can contain
// credentials and must not be included in either export.
type record struct {
	Time         time.Time `json:"time"`
	Event        string    `json:"harbor_event"`
	Username     string    `json:"username,omitempty"`
	UserHash     string    `json:"user_hash,omitempty"`
	Operation    string    `json:"-"`
	ResourceType string    `json:"-"`
	Project      int64     `json:"project_id"`
	Resource     string    `json:"resource"`
	Successful   bool      `json:"successful"`
	journal      *identity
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
	if e.cfg.Pseudonymize {
		client = peer{}
	}
	if e.otlp != nil || e.jsonQueue != nil {
		r := record{
			Event: event, Time: a.OpTime.UTC(), Project: a.ProjectID,
			Operation: a.Operation, ResourceType: a.ResourceType,
			Resource: clean(a.Resource, 1024), Successful: a.IsSuccessful, peer: client,
		}
		if e.cfg.Pseudonymize {
			if a.Username != "" {
				sum := sha256.Sum256([]byte(a.Username))
				r.UserHash = hex.EncodeToString(sum[:])
			}
			// User and membership events can reference a different user.
			if a.ResourceType == "user" || a.ResourceType == "member" ||
				(a.Username != "" && strings.Contains(strings.ToLower(r.Resource), strings.ToLower(a.Username))) {
				r.Resource = "[redacted]"
			}
		} else {
			r.Username = clean(a.Username, 255)
		}
		if r.Time.IsZero() {
			r.Time = time.Now().UTC()
		}
		// Keep a throttled collector from blocking JSON or native logging.
		if e.jsonQueue != nil {
			select {
			case e.jsonQueue <- r:
			default:
				e.jsonDrops.Add(1)
			}
		}
		if e.otlp != nil {
			select {
			case e.otlp <- r:
			default:
				e.dropped.Add(1)
			}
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

func (e *exporter) runJSON() {
	encoder := json.NewEncoder(e.stdout)
	for r := range e.jsonQueue {
		if encoder.Encode(r) != nil {
			e.jsonErrors.Add(1)
		}
	}
}

func (e *exporter) runOTLP() {
	for first := range e.otlp {
		batch := []record{first}
		// The only reader can drain a snapshot of the queue without waiting.
		for n := min(len(e.otlp), 63); n > 0; n-- {
			batch = append(batch, <-e.otlp)
		}
		unconfirmed := e.send(batch)
		e.rejected.Add(unconfirmed)
		e.delivered.Add(uint64(len(batch)) - unconfirmed)
	}
}

func (e *exporter) reportLosses() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	var dropped, rejected, skipped, failed uint64
	for range ticker.C {
		d, r, s, f := e.dropped.Load(), e.rejected.Load(), e.jsonDrops.Load(), e.jsonErrors.Load()
		if d != dropped || r != rejected || s != skipped || f != failed {
			log.Printf("Harbor audit export in the last minute: %d OTLP queue drops, %d unconfirmed OTLP records, %d JSON queue drops, %d JSON write errors", d-dropped, r-rejected, s-skipped, f-failed)
			dropped, rejected, skipped, failed = d, r, s, f
		}
	}
}
