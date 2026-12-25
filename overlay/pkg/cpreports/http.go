// SPDX-License-Identifier: Apache-2.0

// Package cpreports presents read-only risk and scan coverage reports for Harbor administrators.
//
// A scan's High and Critical counters must each match the linked findings
// for that scanner. For older scans without one or both counters, the
// reported High or Critical severity still needs a matching finding.
// Inconsistent scans appear as failed in coverage and contribute no findings
// to JSON or CSV exports. Rescan affected images if another scan has changed
// the severity of a shared vulnerability record.
package cpreports

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/beego/beego/v2/client/orm"

	"github.com/goharbor/harbor/src/common/security"
)

const (
	Path        = "/api/cp/v1/reports"
	exportPath  = Path + "/export"
	exportLimit = 10000
	maxBytes    = 16 << 20
)

var (
	current          *service
	organizationName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	tooLarge         = errors.New("report too large")
)

type service struct {
	db            *sql.DB
	maxAgeHours   int
	organizations bool
	slots         chan struct{}
}

// Initialize runs once in Core, after Harbor has configured its normal database.
func Initialize(_ context.Context) error {
	switch os.Getenv("HARBOR_SECURITY_REPORTS") {
	case "", "false":
		return nil
	case "true":
	default:
		return errors.New("HARBOR_SECURITY_REPORTS must be true or false")
	}
	hours := 24
	if raw := os.Getenv("HARBOR_REPORT_MAX_AGE_HOURS"); raw != "" {
		var err error
		if hours, err = strconv.Atoi(raw); err != nil || hours < 1 || hours > 8760 {
			return errors.New("HARBOR_REPORT_MAX_AGE_HOURS must be an integer between 1 and 8760")
		}
	}
	db, err := orm.GetDB("default")
	if err != nil {
		return err
	}
	current = &service{db: db, maxAgeHours: hours, organizations: os.Getenv("HARBOR_ORGANIZATIONS") == "true", slots: make(chan struct{}, 2)}
	return nil
}

type filter struct {
	project          int
	organization     string
	severity         string
	offset, limit    int
	export, coverage bool
}

func parse(raw string, export, organizations bool) (filter, bool) {
	f := filter{limit: 50, export: export}
	if len(raw) > 1024 {
		return f, false
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return f, false
	}
	for k, values := range q {
		if len(values) != 1 || values[0] == "" {
			return f, false
		}
		v := values[0]
		switch k {
		case "project":
			n, err := strconv.ParseUint(v, 10, 31)
			if err != nil || n == 0 {
				return f, false
			}
			f.project = int(n)
		case "organization":
			if !organizations || !organizationName.MatchString(v) {
				return f, false
			}
			f.organization = v
		case "severity":
			switch v {
			case "critical", "high", "medium", "low", "unknown", "none":
				f.severity = v
			default:
				return f, false
			}
		case "limit", "offset":
			n, err := strconv.ParseUint(v, 10, 31)
			if export || err != nil || n > 100000 {
				return f, false
			}
			if k == "limit" {
				if n < 1 || n > 200 {
					return f, false
				}
				f.limit = int(n)
			} else {
				f.offset = int(n)
			}
		case "kind":
			if !export || v != "coverage" {
				return f, false
			}
			f.coverage = true
		default:
			return f, false
		}
	}
	if export {
		f.limit = exportLimit + 1
	}
	return f, !f.coverage || f.severity == ""
}

func failure(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

// ServeHTTP accepts the authenticated Harbor request outside the usual transaction.
func ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if current == nil || (r.URL.Path != Path && r.URL.Path != exportPath && r.URL.Path != assessmentPath) {
		http.NotFound(w, r)
		return
	}
	user, ok := security.FromContext(r.Context())
	if !ok || user.Name() != "local" || !user.IsAuthenticated() || !user.IsSysAdmin() || user.IsSolutionUser() {
		failure(w, 403, "Harbor administrator access required")
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		failure(w, 405, "Expected GET")
		return
	}
	var f filter
	var sel selection
	if r.URL.Path == assessmentPath {
		sel, ok = parseSelection(r.URL.RawQuery, current.organizations)
	} else {
		f, ok = parse(r.URL.RawQuery, r.URL.Path == exportPath, current.organizations)
	}
	if !ok {
		failure(w, 400, "Invalid report filters or unsupported scope")
		return
	}
	select {
	case current.slots <- struct{}{}:
		defer func() { <-current.slots }()
	default:
		w.Header().Set("Retry-After", "10")
		failure(w, 429, "Report capacity busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var body []byte
	var err error
	if r.URL.Path == assessmentPath {
		body, err = current.assessment(ctx, sel)
	} else {
		body, err = current.read(ctx, f)
	}
	switch {
	case errors.Is(err, sql.ErrNoRows):
		failure(w, 404, "Image manifest outside the selected scope or unavailable")
		return
	case errors.Is(err, tooLarge):
		failure(w, 422, "Report too large. Narrow the scope or request a smaller page.")
		return
	case err != nil:
		failure(w, 503, "Unable to load security report")
		return
	}
	if f.export {
		name := "findings"
		if f.coverage {
			name = "coverage"
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="harbor-`+name+`.csv"`)
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	_, _ = w.Write(body)
}
