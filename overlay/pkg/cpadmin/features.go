// SPDX-License-Identifier: Apache-2.0

package cpadmin

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/goharbor/harbor/src/common/utils"
	"github.com/goharbor/harbor/src/pkg/cplinks"
	"github.com/goharbor/harbor/src/pkg/cppackages"
	"github.com/goharbor/harbor/src/pkg/cptransfer"
	"github.com/goharbor/harbor/src/pkg/workloadidentity"
)

const emptyLinks = `{"projects":{}}`

var transferFingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)
var scheduleHandle = regexp.MustCompile(`^[0-9a-f]{24}$`)

type feature struct {
	Key         string `json:"key"`
	Title       string `json:"title"`
	Enabled     bool   `json:"enabled"`
	Configured  bool   `json:"configured"`
	Managed     bool   `json:"managed"`
	Description string `json:"description"`
}

type change struct {
	RefreshSeconds *int            `json:"refreshSeconds,omitempty"`
	Theme          theme           `json:"theme,omitempty"`
	Action         string          `json:"action"`
	Revision       string          `json:"revision"`
	Key            string          `json:"key,omitempty"`
	Enabled        *bool           `json:"enabled,omitempty"`
	Links          json.RawMessage `json:"links,omitempty"`
	Bindings       json.RawMessage `json:"bindings,omitempty"`
	Profile        string          `json:"profile,omitempty"`
	Fingerprint    string          `json:"profileFingerprint,omitempty"`
	Schedule       string          `json:"schedule,omitempty"`
	ScheduleID     string          `json:"scheduleID,omitempty"`
}

type transfer struct {
	cptransfer.Profile
	JobID           string `json:"job_id"`
	Status          string `json:"status"`
	ScheduleID      string `json:"schedule_id"`
	Schedule        string `json:"schedule"`
	ScheduleStatus  string `json:"schedule_status"`
	ScheduleActive  bool   `json:"schedule_active"`
	ManualChanged   bool   `json:"manual_profile_changed,omitempty"`
	ScheduleChanged bool   `json:"schedule_profile_changed,omitempty"`
}

type view struct {
	RouteOverrides int             `json:"routeOverrides"`
	Theme          theme           `json:"theme"`
	Routes         []packageRoute  `json:"routes"`
	History        []entry         `json:"history"`
	Revision       string          `json:"revision"`
	Writable       bool            `json:"writable"`
	Features       []feature       `json:"features"`
	Links          json.RawMessage `json:"links"`
	Profiles       []transfer      `json:"profiles"`
}

func (s snapshot) links() json.RawMessage {
	if len(s.Links) > 0 {
		return s.Links
	}
	return cplinks.BaseConfig()
}

func hasLinks(data []byte) bool {
	var cfg struct {
		Projects map[string][]string `json:"projects"`
	}
	return json.Unmarshal(data, &cfg) == nil && len(cfg.Projects) > 0
}

func (r *repository) portal(s snapshot) map[string]bool {
	result := map[string]bool{}
	for _, k := range portalKeys {
		result[k] = s.enabled(k, r.defaults[k])
	}
	return result
}

func (r *repository) features(s snapshot) []feature {
	portal := r.portal(s)
	f := []feature{
		{"branding", "Portal branding", portal["branding"], true, true, "Apply live branding and use the product name as the browser title. Turning this off keeps saved overrides for later."},
		{"bookmarks", "Bookmarks", portal["bookmarks"], true, true, "Show saved views and tag shortcuts for each browser account."},
		{"workloadIdentity", "Robot editor", portal["workloadIdentity"], true, true, "Show the administrator's workload identity editor."},
	}
	add := func(key, title, desc string, configured, managed bool) {
		f = append(f, feature{key, title, configured && (!managed || s.enabled(key, true)), configured, managed, desc})
	}
	add("exchange", "Federated robot sign-in", "Control new token exchanges. Existing tokens expire normally and blocked passwords stay blocked.", workloadidentity.Active() != nil, true)
	add("systemRobots", "System robot federation", "The mounted identity policy must allow system robot bindings. These require federated sign-in.", workloadidentity.Active().AllowsSystemRobots(), false)
	add("organizations", "Organizations", "Manage private projects, membership and storage budgets through Organizations.", os.Getenv("HARBOR_ORGANIZATIONS") == "true", false)
	hours := os.Getenv("HARBOR_REPORT_MAX_AGE_HOURS")
	if hours == "" {
		hours = "24"
	}
	add("reports", "Security reports", "Review scan coverage and findings. Scans older than "+hours+" hours are stale.", os.Getenv("HARBOR_SECURITY_REPORTS") == "true", false)
	add("links", "Linked projects", "Use ranked links for authorized pulls. Pushes always target the named repository.", hasLinks(s.links()), true)
	add("packages", "Package repositories", "Allow authenticated reads and authorized writes on the configured package routes.", os.Getenv("HARBOR_PACKAGE_REPOSITORIES_CONFIG") != "", true)
	add("transfers", "Transfer profiles", "Use the Transfers tab to run jobs and manage recurring schedules.", os.Getenv("HARBOR_TRANSFER_CONFIG") != "", false)
	add("audit", "Audit export", "Configure trusted proxy and collector settings on Core.", os.Getenv("HARBOR_AUDIT_EXPORT_CONFIG") != "", false)
	add("policy", "Vulnerability policy", "Keep scan requirements and digest exceptions under deployment control.", os.Getenv("HARBOR_PULL_POLICY_CONFIG") != "", false)
	add("immutability", "Conditional immutability", "Tag protection rules apply at the registry and management API.", os.Getenv("HARBOR_CONDITIONAL_IMMUTABILITY_CONFIG") != "", false)
	add("pgx", "Database metrics", "Core pool telemetry uses the configured OTLP endpoint.", os.Getenv("HARBOR_PGX_METRICS_URL") != "", false)
	add("iam", "RDS IAM", "Core database authentication requires deployment credentials and verified TLS.", os.Getenv("HARBOR_RDS_IAM") == "true", false)
	return f
}

func list(ctx context.Context) ([]cptransfer.Profile, error) {
	if os.Getenv("HARBOR_TRANSFER_CONFIG") == "" {
		return []cptransfer.Profile{}, nil
	}
	return cptransfer.List(ctx)
}

func (r *repository) overview(ctx context.Context, s snapshot, writable bool) (view, error) {
	result := view{
		Revision: s.Revision, Writable: writable, Features: r.features(s),
		Links: s.links(), Profiles: []transfer{}, Theme: s.Theme,
		Routes: s.routes(cppackages.Routes()), RouteOverrides: s.routeOverrides(),
	}
	if result.Theme == nil {
		result.Theme = theme{}
	}
	profiles, err := list(ctx)
	if err != nil {
		return result, unavailable
	}
	seen := map[string]bool{}
	for _, p := range profiles {
		seen[p.Name] = true
	}
	for name, j := range s.Jobs {
		if !seen[name] && (j.Periodic != "" || j.Manual != "") {
			seen[name] = true
			profiles = append(profiles, cptransfer.Profile{Name: name, Kind: "retired"})
		}
	}
	// Jobservice outages do not block management of unrelated controls.
	probe, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	policies, policyErr := cptransfer.Policies(probe)
	for name := range policies {
		if !seen[name] {
			profiles = append(profiles, cptransfer.Profile{Name: name, Kind: "retired"})
		}
	}
	sort.Slice(profiles, func(i, j int) bool { return profiles[i].Name < profiles[j].Name })
	for _, p := range profiles {
		rec := s.Jobs[p.Name]
		status := func(id string) (string, bool) {
			if id == "" {
				return "", false
			}
			info, err := cptransfer.Status(probe, id)
			if errors.Is(err, cptransfer.ErrMissing) {
				return "Missing", false
			}
			if err != nil || info == nil || info.Profile != p.Name {
				return "Unavailable", false
			}
			return info.Status, !info.Matches(p)
		}
		item := transfer{Profile: p, JobID: rec.Manual, ScheduleID: rec.Periodic, Schedule: rec.Cron}
		item.Status, item.ManualChanged = status(rec.Manual)
		item.ScheduleStatus, item.ScheduleChanged = status(rec.Periodic)
		policy, live := policies[p.Name]
		item.ScheduleActive = live
		switch {
		case policyErr != nil:
			item.ScheduleStatus = "Unavailable"
		case live && rec.Periodic == "":
			item.ScheduleID, item.Schedule = policy.ID, policy.Cron
			item.ScheduleStatus, item.ScheduleChanged = "Untracked", policy.Fingerprint != p.Fingerprint
		case rec.Periodic != "" && !live && item.ScheduleStatus != "Unavailable":
			item.ScheduleStatus = "Missing"
		case live && (policy.ID != rec.Periodic || policy.Cron != rec.Cron):
			item.ScheduleStatus = "Unavailable"
		case live:
			item.ScheduleChanged = policy.Fingerprint != p.Fingerprint
		}
		result.Profiles = append(result.Profiles, item)
	}
	return result, nil
}

func (c change) validShape() bool {
	if c.Revision == "" || (c.Action != "repair" && c.ScheduleID != "") {
		return false
	}
	toggle := c.Key != "" || c.Enabled != nil
	task := c.Profile != "" || c.Schedule != "" || c.Fingerprint != ""
	if c.RefreshSeconds != nil {
		return c.Action == "refresh" && (*c.RefreshSeconds == 0 || validRefresh(*c.RefreshSeconds)) &&
			routeKey.MatchString(c.Key) && c.Enabled == nil && !task && c.Links == nil && c.Bindings == nil && c.Theme == nil
	}
	if c.Theme != nil {
		return c.Action == "theme" && !toggle && !task && c.Links == nil && c.Bindings == nil
	}
	switch c.Action {
	case "resetRoutes":
		return !toggle && !task && c.Links == nil && c.Bindings == nil
	case "toggle", "route":
		return c.Enabled != nil && c.Key != "" && !task && c.Links == nil && c.Bindings == nil &&
			(c.Action != "route" || routeKey.MatchString(c.Key))
	case "links":
		return !toggle && !task && c.Links != nil && c.Bindings == nil
	case "bindings":
		return !toggle && !task && c.Bindings != nil && c.Links == nil
	case "run", "schedule", "stop", "cancel", "repair":
		if toggle || c.Profile == "" || c.Links != nil || c.Bindings != nil {
			return false
		}
		if c.Action == "repair" {
			return scheduleHandle.MatchString(c.ScheduleID) && c.Fingerprint == "" && c.Schedule == ""
		}
		if c.Action == "stop" || c.Action == "cancel" {
			return c.Fingerprint == "" && c.Schedule == ""
		}
		if !transferFingerprint.MatchString(c.Fingerprint) {
			return false
		}
		if c.Action == "run" {
			return c.Schedule == ""
		}
		fields := strings.Fields(c.Schedule)
		if len(c.Schedule) > 256 || len(fields) != 6 || fields[0] != "0" {
			return false
		}
		cron, err := utils.CronParser().Parse(strings.Join(fields, " "))
		return err == nil && utils.IsCronReachable(cron)
	default:
		return false
	}
}

func (r *repository) apply(ctx context.Context, s *snapshot, c change) (string, error) {
	if !c.validShape() {
		return "", invalid
	}
	switch c.Action {
	case "theme":
		s.Theme = c.Theme
		if len(s.Theme) > 0 {
			s.Flags["branding"] = true
		}
		return "", nil
	case "resetRoutes":
		s.DisabledRoutes = nil
		s.RefreshSeconds = nil
		return "", nil
	case "route", "refresh":
		return "", s.setRoute(cppackages.Routes(), c)
	case "toggle":
		for _, f := range r.features(*s) {
			if f.Key == c.Key && f.Managed && f.Configured {
				s.Flags[c.Key] = *c.Enabled
				return "", nil
			}
		}
		return "", invalid
	case "links":
		if cplinks.Validate(c.Links) != nil {
			return "", invalid
		}
		s.Links = c.Links
		s.Flags["links"] = hasLinks(c.Links)
		return "", nil
	case "bindings":
		if workloadidentity.Active() == nil || len(c.Bindings) > 1<<20 || c.Bindings[0] != '{' || workloadidentity.ValidateTransition(s.Bindings, c.Bindings) != nil {
			return "", invalid
		}
		s.Bindings = c.Bindings
		return "", nil
	default:
		return modifyJob(ctx, s, c)
	}
}

func modifyJob(ctx context.Context, s *snapshot, c change) (string, error) {
	rec := s.Jobs[c.Profile]
	if c.Action == "repair" || c.Action == "stop" {
		id := rec.Periodic
		if c.Action == "repair" {
			if id != "" && c.ScheduleID != id {
				return "", conflict
			}
			id = c.ScheduleID
		}
		if id == "" {
			return "", invalid
		}
		err := cptransfer.RetireSchedule(ctx, c.Profile, id, rec.Cron, c.Action == "repair", rec.Periodic == "")
		if errors.Is(err, cptransfer.ErrChanged) {
			return "", conflict
		}
		if err != nil {
			return "", unavailable
		}
		rec.Periodic, rec.Cron = "", ""
		s.Jobs[c.Profile] = rec
		return "", nil
	}
	if c.Action == "cancel" {
		id := rec.Manual
		if id == "" {
			return "", invalid
		}
		prior, err := cptransfer.Status(ctx, id)
		if err != nil || prior == nil || prior.Profile != c.Profile {
			return "", unavailable
		}
		if err = cptransfer.Stop(ctx, id); err != nil {
			return "", unavailable
		}
		return "", nil
	}
	if c.Action == "schedule" && rec.Periodic != "" {
		return "", invalid
	}
	if c.Action == "run" && rec.Manual != "" {
		prev, err := cptransfer.Status(ctx, rec.Manual)
		if !errors.Is(err, cptransfer.ErrMissing) && (err != nil || prev == nil || prev.Profile != c.Profile) {
			return "", unavailable
		}
		if prev != nil && (prev.Status == "Running" || prev.Status == "Pending") {
			return "", invalid
		}
	}
	var id string
	var err error
	created := true
	if c.Action == "schedule" {
		id, created, err = cptransfer.Schedule(ctx, c.Profile, c.Schedule, c.Fingerprint)
	} else {
		id, err = cptransfer.Submit(ctx, c.Profile, c.Schedule, c.Fingerprint)
	}
	if errors.Is(err, cptransfer.ErrChanged) {
		return "", conflict
	}
	if err != nil || id == "" {
		return "", unavailable
	}
	if c.Action == "schedule" {
		rec.Periodic = id
		rec.Cron = strings.Join(strings.Fields(c.Schedule), " ")
	} else {
		rec.Manual = id
	}
	s.Jobs[c.Profile] = rec
	if !created {
		return "", nil
	}
	return id, nil
}

func compensate(jobID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := cptransfer.Stop(ctx, jobID); err != nil {
		log.Printf("transfer settings commit failed, check job %q in Jobservice", jobID)
	}
}
