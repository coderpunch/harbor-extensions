// SPDX-License-Identifier: Apache-2.0

package cpaudit

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"github.com/beego/beego/v2/client/orm"
	"github.com/goharbor/harbor/src/pkg/auditext/model"
)

//go:embed journal.sql
var journalSchema string

type identity struct {
	stream           string
	sequence, source int64
	observed         time.Time
	action, scope    string
}

type journal struct {
	db              *sql.DB
	exporter        *exporter
	binding, stream string
}

// Initialize runs in Core after its normal DB setup and optional extension
// histories exist. The native sink and the administrative histories remain
// authoritative. Their INSERT triggers participate in the writer's transaction.
func Initialize(ctx context.Context, skipNative bool) error {
	if active == nil || !active.cfg.Durable {
		return nil
	}
	if skipNative {
		return errors.New("durable_otlp requires Harbor audit database storage")
	}
	db, err := orm.GetDB("default")
	if err != nil {
		return err
	}
	init, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	j, err := active.install(init, db)
	if err != nil {
		return err
	}
	go j.run(ctx)
	return nil
}

func (e *exporter) install(ctx context.Context, db *sql.DB) (*journal, error) {
	events := slices.Clone(e.cfg.Events)
	if len(events) == 0 {
		events = append(slices.Clone(model.EventTypes), "create_tag", "delete_tag", "update_feature", "update_organization")
	}
	slices.Sort(events)
	selected := strings.Join(slices.Compact(events), ",")
	// Tie retained records to one destination and selection. Rotating the
	// authentication file does not change the identity of the collector.
	binding := fmt.Sprintf("%x", sha256.Sum256([]byte("v1\n"+e.cfg.Endpoint+"\n"+selected)))
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock(6723901, 73524)"); err != nil {
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, journalSchema); err != nil {
		return nil, err
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return nil, err
	}
	// Bootstrap both singletons only for a fresh journal. Losing one is a
	// recovery event, never permission to silently start a new sequence.
	if _, err = tx.ExecContext(ctx, `WITH created AS (
        INSERT INTO public.cp_audit_stream_v1(singleton,stream_id,binding,selected)
        SELECT true,$1,$2,string_to_array($3,',')
        WHERE NOT EXISTS (SELECT FROM public.cp_audit_cursor_v1)
          AND NOT EXISTS (SELECT FROM public.cp_audit_journal_v1)
        ON CONFLICT DO NOTHING RETURNING singleton
    ) INSERT INTO public.cp_audit_cursor_v1(singleton) SELECT singleton FROM created`, hex.EncodeToString(random[:]), binding, selected); err != nil {
		return nil, err
	}
	j := &journal{db: db, exporter: e, binding: binding}
	if err = tx.QueryRowContext(ctx, `SELECT stream_id FROM public.cp_audit_stream_v1 s
        JOIN public.cp_audit_cursor_v1 d USING(singleton)
        WHERE s.binding=$1 AND s.selected=string_to_array($2,',') AND d.ack<=s.tail`, binding, selected).Scan(&j.stream); err != nil {
		return nil, errors.New("audit journal missing, inconsistent or bound to another destination or selection")
	}
	for _, table := range []string{"audit_log_ext", "cp_feature_changes_v1", "cp_org_changes_v1"} {
		if table != "audit_log_ext" {
			var found bool
			if err = tx.QueryRowContext(ctx, "SELECT to_regclass($1) IS NOT NULL", "public."+table).Scan(&found); err != nil {
				return nil, err
			}
			if !found {
				continue
			}
		}
		// Only the literal table names above are interpolated.
		if _, err = tx.ExecContext(ctx, "CREATE OR REPLACE TRIGGER cp_audit_capture_v1 AFTER INSERT ON public."+table+" FOR EACH ROW EXECUTE FUNCTION public.cp_audit_capture_v1()"); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return j, nil
}

func (j *journal) batch(ctx context.Context, tx *sql.Tx, ack, tail int64) ([]record, error) {
	rows, err := tx.QueryContext(ctx, `SELECT seq,event,source_id,occurred,observed,project_id,success,actor_hash,scope_hash,action
        FROM public.cp_audit_journal_v1 WHERE seq>$1 AND seq<=$2 ORDER BY seq LIMIT 64`, ack, tail)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	batch := make([]record, 0, 64)
	for rows.Next() {
		id := &identity{stream: j.stream}
		r := record{journal: id}
		if err = rows.Scan(&id.sequence, &r.Event, &id.source, &r.Time, &id.observed, &r.Project, &r.Successful, &r.UserHash, &id.scope, &id.action); err != nil {
			return nil, err
		}
		if id.sequence != ack+1+int64(len(batch)) {
			return nil, nil
		}
		r.Operation, r.ResourceType, _ = strings.Cut(r.Event, "_")
		r.Resource = "sha256:" + id.scope
		batch = append(batch, r)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if int64(len(batch)) != min(tail-ack, 64) {
		return nil, nil
	}
	return batch, nil
}

// Commit the cursor only after the whole batch is accepted. A replica holds
// the independent cursor lock for at most one bounded HTTP attempt. A failed
// commit after remote success can replay the batch with unchanged identities.
func (j *journal) step(parent context.Context) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	tx, err := j.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var ack, tail int64
	var failures int
	var due bool
	var blocked, binding, stream string
	err = tx.QueryRowContext(ctx, `SELECT d.ack,d.blocked,d.failures,d.retry_at<=clock_timestamp(),s.tail,s.binding,s.stream_id
        FROM public.cp_audit_cursor_v1 d JOIN public.cp_audit_stream_v1 s USING(singleton)
        FOR UPDATE OF d SKIP LOCKED`).Scan(&ack, &blocked, &failures, &due, &tail, &binding, &stream)
	if errors.Is(err, sql.ErrNoRows) {
		// A busy worker is normal. Missing cursor or stream rows are not.
		var exists bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM public.cp_audit_cursor_v1 JOIN public.cp_audit_stream_v1 USING(singleton))").Scan(&exists); err != nil {
			return 0, err
		}
		if !exists {
			return 0, errors.New("missing audit state")
		}
		return time.Second, nil
	}
	if err != nil {
		return 0, err
	}
	if binding != j.binding || stream != j.stream || ack > tail {
		return 0, errors.New("unexpected audit state")
	}
	e := j.exporter
	e.pending.Store(uint64(tail - ack))
	if blocked != "" {
		e.blocked.Store(1)
		if blocked == "gap" {
			e.gap.Store(1)
		}
		return 5 * time.Second, nil
	}
	e.blocked.Store(0)
	e.gap.Store(0)
	if ack == tail || !due {
		return time.Second, nil
	}
	batch, err := j.batch(ctx, tx, ack, tail)
	if err != nil {
		return 0, err
	}
	var retryIn time.Duration
	if len(batch) == 0 {
		blocked = "gap"
	} else {
		body, err := marshal(batch)
		if err != nil {
			return 0, err
		}
		if failures > 0 {
			e.retries.Add(1)
		}
		rejected, retry, minimum := e.post(ctx, body, uint64(len(batch)))
		switch {
		case retry:
			retryIn = max(minimum, time.Second<<min(failures, 6))
			failures = min(failures+1, 7)
		case rejected > 0:
			// OTLP partial responses do not identify the rejected records.
			// Retain the entire batch for deliberate operator reconciliation.
			blocked = "rejected"
		default:
			ack += int64(len(batch))
			failures = 0
		}
	}
	if _, err = tx.ExecContext(ctx, `UPDATE public.cp_audit_cursor_v1
        SET ack=$1,blocked=$2,failures=$3,retry_at=clock_timestamp()+$4::bigint * interval '1 millisecond'
        WHERE singleton`, ack, blocked, failures, retryIn.Milliseconds()); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	if blocked != "" {
		e.blocked.Store(1)
		if blocked == "gap" {
			e.gap.Store(1)
		}
		log.Printf("Harbor durable audit delivery blocked at sequence %d (%s). Retained records require reconciliation.", ack+1, blocked)
		return 5 * time.Second, nil
	}
	if retryIn > 0 {
		return retryIn, nil
	}
	e.pending.Store(uint64(tail - ack))
	e.delivered.Add(uint64(len(batch)))
	return 0, nil
}

func (j *journal) run(ctx context.Context) {
	for ctx.Err() == nil {
		wait, err := j.step(ctx)
		if err != nil {
			if j.exporter.dbErrors.Add(1)%12 == 1 {
				log.Print("Harbor durable audit storage unavailable or inconsistent. Delivery will resume after recovery.")
			}
			wait = 5 * time.Second
		}
		if wait > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(wait):
			}
		}
	}
}
