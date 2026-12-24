// SPDX-License-Identifier: Apache-2.0

package cporg

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"time"

	"github.com/beego/beego/v2/client/orm"
	"github.com/goharbor/harbor/src/lib/config"
)

//go:embed schema.sql
var schema string

var active *sql.DB

// Initialize installs enforcement only when expressly enabled. A disabled API
// never tears down protection for an existing managed project.
func Initialize(ctx context.Context) error {
	switch os.Getenv("HARBOR_ORGANIZATIONS") {
	case "", "false":
		return nil
	case "true":
	default:
		return errors.New("HARBOR_ORGANIZATIONS must be true or false")
	}
	if config.GetQuotaUpdateProvider() != "db" || !config.QuotaPerProjectEnable(ctx) {
		return errors.New("organization budgets require project quotas and QUOTA_UPDATE_PROVIDER=db")
	}
	db, err := orm.GetDB("default")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := bootstrap(ctx, db); err != nil {
		return err
	}
	active = db
	return nil
}

const serialize = "SELECT pg_advisory_xact_lock(6723901, 73527)"

func bootstrap(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, serialize); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, schema); err != nil {
		return err
	}
	return tx.Commit()
}

func execute(ctx context.Context, db *sql.DB, a Actor, c *Change) (View, error) {
	if !validIdentity(a.UserID, a.Username) {
		return View{}, errForbidden
	}
	opts := &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	if c == nil {
		opts.Isolation = sql.LevelRepeatableRead
		opts.ReadOnly = true
	} else if err := c.validate(); err != nil {
		return View{}, err
	}
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return View{}, err
	}
	defer tx.Rollback()
	if c != nil {
		if _, err := tx.ExecContext(ctx, serialize); err != nil {
			return View{}, err
		}
	}
	// Do not rely on username alone. Harbor can recycle deleted usernames.
	var admin bool
	query := "SELECT sysadmin_flag FROM public.harbor_user WHERE user_id=$1 AND username=$2 AND NOT deleted"
	if c != nil {
		query += " FOR SHARE"
	}
	err = tx.QueryRowContext(ctx, query, a.UserID, a.Username).Scan(&admin)
	if errors.Is(err, sql.ErrNoRows) {
		return View{}, errForbidden
	}
	if err != nil {
		return View{}, err
	}
	if a.SystemAdmin && !admin && !a.ExternalAdmin {
		return View{}, errForbidden
	}
	if c != nil {
		if err := apply(ctx, tx, a, *c); err != nil {
			return View{}, err
		}
	}
	view, err := visible(ctx, tx, a, "")
	if err != nil {
		return View{}, err
	}
	if !a.SystemAdmin && len(view.Organizations) == 0 {
		return View{}, errForbidden
	}
	return view, tx.Commit()
}

// The immutable audit row contains the exact state at each successful edit.
// Scope the read in SQL so unprivileged callers cannot enumerate other tenants.
func visible(ctx context.Context, tx *sql.Tx, a Actor, name string) (View, error) {
	v := View{SystemAdmin: a.SystemAdmin, PolicySupported: true, PrincipalsSupported: true, ProxySupported: true, Organizations: []Organization{}}
	rows, err := tx.QueryContext(ctx, `
		SELECT o.name,o.revision,s.current_state
		FROM public.cp_orgs_v1 o JOIN public.cp_org_changes_v1 s USING(revision)
		WHERE ($1::text='' OR o.name=$1) AND ($2 OR EXISTS (
			SELECT FROM public.cp_org_members_v1 m
			WHERE m.organization=o.name AND m.user_id=$3 AND m.username=$4 AND m.role='admin'))
		ORDER BY o.name`, name, a.SystemAdmin, a.UserID, a.Username)
	if err != nil {
		return View{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var key, rev string
		var raw []byte
		if err := rows.Scan(&key, &rev, &raw); err != nil {
			return View{}, err
		}
		var o Organization
		if json.Unmarshal(raw, &o) != nil || o.Name != key || o.Revision != rev || (Change{"save", o}).validate() != nil {
			return View{}, errDrift
		}
		v.Organizations = append(v.Organizations, o)
	}
	return v, rows.Err()
}

func apply(ctx context.Context, tx *sql.Tx, a Actor, c Change) error {
	o := c.Organization
	seen, err := visible(ctx, tx, a, o.Name)
	if err != nil {
		return err
	}
	var old *Organization
	if len(seen.Organizations) > 0 {
		old = &seen.Organizations[0]
	}
	if !a.SystemAdmin && (old == nil || c.Action != "save" || o.Revision == "0") {
		return errForbidden
	}
	if (old == nil && o.Revision != "0") || (old != nil && old.Revision != o.Revision) {
		return errConflict
	}
	if !a.SystemAdmin && !delegatedChange(*old, o) {
		return errForbidden
	}

	// Exclude concurrent native policy writes between eligibility checks and
	// installing the association. Quota reservations use separate row locks.
	if _, err := tx.ExecContext(ctx, `LOCK TABLE public.project, public.project_member,
		public.project_metadata, public.robot, public.quota, public.properties, public.user_group
		IN SHARE ROW EXCLUSIVE MODE`); err != nil {
		return err
	}
	var next *Organization
	if c.Action == "save" {
		o.preservePrincipals(old)
		// Save requests from older clients omit policy. Keep inherited
		// controls unless a system administrator explicitly clears them.
		if o.Policy == nil && old != nil {
			o.Policy = old.Policy
		}
		if o.Policy != nil && *o.Policy == (Policy{}) {
			o.Policy = nil
		}
		next = &o
	}
	if proxyCount(old) > 0 || proxyCount(next) > 0 {
		if _, err := tx.ExecContext(ctx, "LOCK TABLE public.registry IN SHARE ROW EXCLUSIVE MODE"); err != nil {
			return err
		}
	}
	changes, err := preparePolicies(ctx, tx, old, next)
	if err != nil {
		return err
	}
	if old != nil {
		if err := detach(ctx, tx, *old, next); err != nil {
			return err
		}
	}
	if err := audit(ctx, tx, a, c.Action, o.Name, old, next); err != nil {
		return err
	}
	if next == nil {
		_, err = tx.ExecContext(ctx, "DELETE FROM public.cp_orgs_v1 WHERE name=$1", o.Name)
	} else {
		err = attach(ctx, tx, *next, old)
	}
	if err != nil {
		return err
	}
	return writePolicies(ctx, tx, changes)
}

func audit(ctx context.Context, tx *sql.Tx, a Actor, action, name string, previous, current *Organization) error {
	var revision int64
	// Sequence revisions are never reused, including after delete/recreate.
	err := tx.QueryRowContext(ctx, `SELECT nextval(pg_get_serial_sequence('public.cp_org_changes_v1','revision'))`).Scan(&revision)
	if err != nil {
		return err
	}
	if current != nil {
		current.Revision = strconv.FormatInt(revision, 10)
	}
	before, err := json.Marshal(previous)
	if err != nil {
		return err
	}
	after, err := json.Marshal(current)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO public.cp_org_changes_v1
		(revision,actor_id,actor,organization,action,previous,current_state)
		VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb)`, revision, a.UserID, a.Username, name, action, string(before), string(after))
	return err
}
