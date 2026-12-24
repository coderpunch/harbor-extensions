// SPDX-License-Identifier: Apache-2.0

// Package cpadmin manages live, non-secret Harbor extension settings in PostgreSQL.
package cpadmin

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/beego/beego/v2/client/orm"
	strict "sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/cppackages"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
)

type settings struct {
	RefreshSeconds map[string]int  `json:"refreshSeconds,omitempty"`
	Theme          theme           `json:"theme,omitempty"`
	DisabledRoutes map[string]bool `json:"disabledRoutes,omitempty"`
	Flags          map[string]bool `json:"flags"`
	Links          json.RawMessage `json:"links,omitempty"`
	Bindings       json.RawMessage `json:"bindings,omitempty"`
	Jobs           map[string]runs `json:"jobs"`
}

type runs struct {
	Manual   string `json:"manual,omitempty"`
	Periodic string `json:"periodic,omitempty"`
	Cron     string `json:"cron,omitempty"`
}

type snapshot struct {
	settings
	Revision string
}

type repository struct {
	db       *sql.DB
	defaults map[string]bool
}

var active *repository

var portalKeys = []string{"branding", "bookmarks", "workloadIdentity"}

func strictJSON(data []byte, dst any) error {
	problems, err := strict.UnmarshalStrict(data, dst)
	if err != nil || len(problems) != 0 {
		return errors.New("invalid configuration")
	}
	return nil
}

func portalDefaults(raw string) (map[string]bool, error) {
	values := map[string]bool{}
	if raw != "" {
		var data map[string]*bool
		if strictJSON([]byte(raw), &data) != nil || data == nil {
			return nil, errors.New("invalid portal defaults")
		}
		for k, v := range data {
			if (k != "branding" && k != "bookmarks" && k != "workloadIdentity") || v == nil {
				return nil, errors.New("invalid portal feature")
			}
			values[k] = *v
		}
	}
	return values, nil
}

// Initialize runs once after Harbor has loaded its normal database settings.
// The schema is separate from the upstream schema migration version.
func Initialize(ctx context.Context) error {
	switch os.Getenv("HARBOR_FEATURE_MANAGEMENT") {
	case "", "false":
		return nil
	case "true":
	default:
		return errors.New("HARBOR_FEATURE_MANAGEMENT must be true or false")
	}
	d, err := portalDefaults(os.Getenv("HARBOR_PORTAL_DEFAULTS"))
	if err != nil {
		return err
	}
	db, err := orm.GetDB("default")
	if err != nil {
		return err
	}
	repo := &repository{db: db, defaults: d}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err = repo.bootstrap(ctx); err != nil {
		return err
	}
	s, err := repo.read(ctx)
	if err != nil {
		return err
	}
	if _, err = s.bind(ctx); err != nil {
		return errors.New("stored feature settings conflict with deployment policy")
	}
	active = repo
	return nil
}

func (r *repository) bootstrap(ctx context.Context) error {
	// Avoid requiring DDL at every restart when an operator provisioned the tables.
	var installed bool
	if err := r.db.QueryRowContext(ctx, `SELECT to_regclass('public.cp_features_v1') IS NOT NULL AND to_regclass('public.cp_feature_changes_v1') IS NOT NULL`).Scan(&installed); err != nil {
		return err
	}
	if installed {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, statement := range []string{
		`SELECT pg_advisory_xact_lock(6723901, 73521)`,
		`CREATE TABLE IF NOT EXISTS public.cp_features_v1 (
     singleton boolean PRIMARY KEY CHECK (singleton), revision bigint NOT NULL, settings text NOT NULL)`,
		`CREATE TABLE IF NOT EXISTS public.cp_feature_changes_v1 (
     revision bigint PRIMARY KEY, actor text NOT NULL, operation text NOT NULL,
     target text NOT NULL, changed_at timestamptz NOT NULL DEFAULT now())`,
		`INSERT INTO public.cp_features_v1(singleton, revision, settings) VALUES(true,1,'{}') ON CONFLICT DO NOTHING`,
	} {
		if _, err = tx.ExecContext(ctx, statement); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func decode(row *sql.Row) (snapshot, error) {
	var s snapshot
	var b []byte
	if err := row.Scan(&s.Revision, &b); err != nil {
		return s, err
	}
	s.Flags = make(map[string]bool)
	s.Jobs = make(map[string]runs)
	if len(b) > 3<<20 || strictJSON(b, &s.settings) != nil || s.Flags == nil || s.Jobs == nil {
		return s, errors.New("invalid stored settings")
	}
	return s, nil
}

const selectState = `SELECT revision, settings FROM public.cp_features_v1 WHERE singleton`

func (r *repository) read(ctx context.Context) (snapshot, error) {
	return decode(r.db.QueryRowContext(ctx, selectState))
}

func (s snapshot) enabled(key string, fallback bool) bool {
	if b, ok := s.Flags[key]; ok {
		return b
	}
	return fallback
}

func (s snapshot) bind(ctx context.Context) (context.Context, error) {
	ctx, err := s.bindRoutes(ctx)
	if err != nil {
		return nil, err
	}
	if len(s.Bindings) > 0 {
		ctx, err = workloadidentity.WithConfig(ctx, s.Bindings)
		if err != nil {
			return nil, err
		}
	}
	if !s.enabled("exchange", true) {
		ctx = workloadidentity.WithExchangeDisabled(ctx)
	}
	links := s.Links
	if !s.enabled("links", true) {
		links = []byte(emptyLinks)
	}
	if len(links) > 0 {
		ctx, err = cplinks.WithConfig(ctx, links)
		if err != nil {
			return nil, err
		}
	}
	return ctx, nil
}

var conflict = errors.New("feature settings changed, reload before saving")
var invalid = errors.New("invalid feature change")
var unavailable = errors.New("transfer service unavailable")

// Serialize administrative changes across all Core replicas. The writer locks
// the settings row and, for delegated edits, the specific reviewed robot.
// Normal requests use PostgreSQL's nonblocking snapshot.
func (r *repository) save(ctx context.Context, who string, c change) (snapshot, error) {
	return r.saveChecked(ctx, who, c, nil)
}

func (r *repository) saveChecked(ctx context.Context, who string, c change, review *robotReview) (snapshot, error) {
	var zero snapshot
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return zero, err
	}
	defer tx.Rollback()
	s, err := decode(tx.QueryRowContext(ctx, selectState+" FOR UPDATE"))
	if err != nil {
		return zero, err
	}
	if c.Revision != s.Revision {
		return zero, conflict
	}
	if review != nil {
		if err := review.check(ctx, tx); err != nil {
			return zero, err
		}
	}
	created, err := r.apply(ctx, &s, c)
	if err != nil {
		return zero, err
	}
	// Jobservice and Postgres are separate systems. Compensate a submission if
	// persisting its handle fails. Never stop an earlier, unrelated job.
	committed := false
	defer func() {
		if !committed && created != "" {
			compensate(created)
		}
	}()
	b, err := encodeSettings(ctx, s.settings)
	if err != nil {
		return zero, invalid
	}
	if err := tx.QueryRowContext(ctx, `UPDATE public.cp_features_v1 SET settings=$1, revision=revision+1 WHERE singleton RETURNING revision`, string(b)).Scan(&s.Revision); err != nil {
		return zero, err
	}
	target := c.Key
	if review != nil {
		target = review.target()
	}
	if c.Action == "route" || c.Action == "refresh" {
		target = c.routeTarget(cppackages.Routes())
	}
	if c.Action == "theme" {
		target = "branding"
		if len(c.Theme) == 0 {
			target = "reset"
		}
	}
	if c.Profile != "" {
		target = c.Profile
	}
	if c.Enabled != nil {
		target += "=" + strconv.FormatBool(*c.Enabled)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.cp_feature_changes_v1(revision,actor,operation,target) VALUES ($1,$2,$3,$4)`, s.Revision, who, c.Action, target); err != nil {
		return zero, err
	}
	if err := tx.Commit(); err != nil {
		return zero, fmt.Errorf("feature commit failed: %w", err)
	}
	committed = true
	return s, nil
}

// Recheck the exact bytes that PostgreSQL will serve. JSON encoding can expand
// characters such as ampersands inside an otherwise valid 1 MiB binding file.
func encodeSettings(ctx context.Context, cfg settings) ([]byte, error) {
	b, err := json.Marshal(cfg)
	var check snapshot
	if err != nil || len(b) > 3<<20 || strictJSON(b, &check.settings) != nil ||
		check.Flags == nil || check.Jobs == nil ||
		(len(check.Links) > 0 && cplinks.Validate(check.Links) != nil) {
		return nil, invalid
	}
	if _, err = check.bind(ctx); err != nil {
		return nil, invalid
	}
	return b, nil
}
