// SPDX-License-Identifier: Apache-2.0

// Package cppolicy adds a scan policy at the last point before Harbor serves
// a resolved manifest. Existing project policies continue to apply.
package cppolicy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/opencontainers/go-digest"
	strict "sigs.k8s.io/json"

	"github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/controller/scan"
	"github.com/goharbor/harbor/src/jobservice/job"
	herrors "github.com/goharbor/harbor/src/lib/errors"
	dao "github.com/goharbor/harbor/src/pkg/scan/dao/scan"
	v1 "github.com/goharbor/harbor/src/pkg/scan/rest/v1"
	"github.com/goharbor/harbor/src/pkg/scan/vuln"
	"github.com/goharbor/harbor/src/server/middleware/util"
)

// Configuration is read once, at startup. Exception grants are checked on
// each request so expiry takes effect even if the config is not reloaded.
type exception struct {
	Digest  string    `json:"digest"`
	ID      string    `json:"id"`
	Package string    `json:"package"`
	Version string    `json:"version"`
	Until   time.Time `json:"until"`
	Reason  string    `json:"reason"`
}

type findingKey struct{ digest, id, pkg, version string }

type rule struct {
	Project     string        `json:"project"`
	MaxScanAge  string        `json:"max_scan_age"`
	DenyAt      vuln.Severity `json:"deny_at"`
	FixableOnly bool          `json:"fixable_only"`
	DenyIDs     []string      `json:"deny_ids"`
	Exceptions  []exception   `json:"exceptions"`
	age         time.Duration
	denied      map[string]bool
	expiry      map[findingKey]time.Time
}

type rules map[string]*rule

var active rules

func init() {
	path, enabled := os.LookupEnv("HARBOR_PULL_POLICY_CONFIG")
	if !enabled {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		log.Fatal("cannot open HARBOR_PULL_POLICY_CONFIG: ", err)
	}
	defer f.Close()
	active, err = parse(f)
	if err != nil {
		log.Fatal("invalid HARBOR_PULL_POLICY_CONFIG: ", err)
	}
}

var name = regexp.MustCompile("^[a-z0-9]+([._-]+[a-z0-9]+)*$")

func parse(r io.Reader) (rules, error) {
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("cannot read policy or size exceeds 1 MiB")
	}
	var cfg struct {
		Projects []*rule `json:"projects"`
	}
	if problems, err := strict.UnmarshalStrict(data, &cfg); err != nil || len(problems) != 0 || len(cfg.Projects) == 0 {
		return nil, errors.New("expected strict JSON with a nonempty projects array")
	}
	out := rules{}
	for i, p := range cfg.Projects {
		if p == nil || !name.MatchString(p.Project) || out[p.Project] != nil {
			return nil, fmt.Errorf("invalid or repeated project at index %d", i)
		}
		p.age, err = time.ParseDuration(p.MaxScanAge)
		if err != nil || p.age <= 0 {
			return nil, fmt.Errorf("invalid max_scan_age at index %d", i)
		}
		switch p.DenyAt {
		case vuln.Low, vuln.Medium, vuln.High, vuln.Critical:
		default:
			return nil, fmt.Errorf("invalid deny_at at index %d", i)
		}
		p.denied = map[string]bool{}
		for _, id := range p.DenyIDs {
			if strings.TrimSpace(id) == "" || strings.TrimSpace(id) != id || p.denied[id] {
				return nil, fmt.Errorf("invalid or repeated deny_ids entry at project index %d", i)
			}
			p.denied[id] = true
		}
		p.expiry = map[findingKey]time.Time{}
		for _, e := range p.Exceptions {
			key := findingKey{e.Digest, e.ID, e.Package, e.Version}
			if _, dup := p.expiry[key]; dup || p.denied[e.ID] {
				return nil, fmt.Errorf("conflicting exception at project index %d", i)
			}
			if _, err := digest.Parse(e.Digest); err != nil || e.Until.IsZero() || strings.TrimSpace(e.Reason) == "" || strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.Package) == "" || strings.TrimSpace(e.Version) == "" {
				return nil, fmt.Errorf("invalid exception at project index %d", i)
			}
			p.expiry[key] = e.Until
		}
		out[p.Project] = p
	}
	return out, nil
}

// Restricted projects may serve only local manifests. Remote cache responses
// bypass the normal content-trust and vulnerability middleware in Harbor.
func Restricted(project string) bool { return active[project] != nil }

// Check is called once per registry GET/HEAD, including cache hits. Check
// both project rules against the actual digest being served, before any 304.
func Check(req *http.Request, repository, origin string, art *artifact.Artifact) error {
	if len(active) == 0 {
		return nil
	}
	target, _, _ := strings.Cut(repository, "/")
	policies := active.matching(target, origin)
	if len(policies) == 0 {
		return nil
	}
	if art == nil || art.RepositoryName != repository || art.Digest == "" {
		return denied("artifact resolution failed")
	}
	// Follow Harbor's multi-platform model. Check individual manifests on
	// their pull, not the index that points to them.
	if art.IsImageIndex() {
		return nil
	}
	skip, err := util.SkipPolicyChecking(req, art.ProjectID, art.ID)
	if err != nil {
		return denied("could not determine scanner access")
	}
	if skip {
		return nil
	}
	return checkReports(req.Context(), scan.DefaultController, art, policies, time.Now())
}

func (rs rules) matching(target, origin string) []*rule {
	var result []*rule
	if p := rs[target]; p != nil {
		result = append(result, p)
	}
	if p := rs[origin]; p != nil && origin != target {
		result = append(result, p)
	}
	return result
}

func denied(msg string) error {
	return herrors.New(nil).WithCode(herrors.PROJECTPOLICYVIOLATION).WithMessage("Pull policy denied this manifest. " + msg)
}

type reports interface {
	GetReport(context.Context, *artifact.Artifact, []string) ([]*dao.Report, error)
}

// Assessment describes only the optional Core vulnerability gate for a
// direct manifest read. Registry authorization, native controls and linked
// project checks are separate. Never return exception reasons or credentials.
type Assessment struct {
	Policy         string     `json:"policy"`
	Reason         string     `json:"reason"`
	EvaluatedAt    time.Time  `json:"evaluated_at"`
	ScannerUUID    string     `json:"scanner_uuid"`
	ReportUUID     string     `json:"report_uuid"`
	MimeType       string     `json:"mime_type"`
	Status         string     `json:"status"`
	GeneratedAt    *time.Time `json:"scan_generated_at"`
	ScannedAt      *time.Time `json:"scanned_at"`
	DenyAt         string     `json:"deny_at"`
	MaxScanAge     string     `json:"max_scan_age"`
	FixableOnly    bool       `json:"fixable_only"`
	ExceptionUntil *time.Time `json:"exception_until"`
}

// Assess runs the same evaluation as the direct manifest gate, without
// changing the registry request, serving an artifact or issuing a grant.
func Assess(ctx context.Context, art *artifact.Artifact) Assessment {
	target, _, _ := strings.Cut(art.RepositoryName, "/")
	return assessReports(ctx, scan.DefaultController, art, active.matching(target, ""), time.Now().UTC())
}

func checkReports(ctx context.Context, source reports, art *artifact.Artifact, policies []*rule, now time.Time) error {
	result := assessReports(ctx, source, art, policies, now)
	if result.Policy == "deny" {
		return denied(result.Reason)
	}
	return nil
}

func assessReports(ctx context.Context, source reports, art *artifact.Artifact, policies []*rule, now time.Time) Assessment {
	result := Assessment{EvaluatedAt: now, Policy: "deny"}
	reject := func(reason string) Assessment {
		result.Reason = reason
		return result
	}
	if len(policies) == 0 {
		result.Policy = "unconfigured"
		result.Reason = "No additional scan policy applies to this project."
		return result
	}
	result.DenyAt = string(policies[0].DenyAt)
	result.MaxScanAge = policies[0].MaxScanAge
	result.FixableOnly = policies[0].FixableOnly

	// The report query uses this same order. An unsuccessful native
	// scan must never fall back to an older generic report.
	for _, mime := range []string{v1.MimeTypeNativeReport, v1.MimeTypeGenericVulnerabilityReport} {
		rows, err := source.GetReport(ctx, art, []string{mime})
		if err != nil {
			return reject("Scan results are unavailable.")
		}
		if len(rows) == 0 {
			continue
		}
		// Harbor has a unique constraint on digest, registration and MIME.
		// A direct image manifest must have exactly one matching result.
		if len(rows) != 1 || rows[0] == nil {
			return reject("Ambiguous scan results.")
		}
		row := rows[0]
		if row.Digest != art.Digest || row.MimeType != mime || row.UUID == "" || row.RegistrationUUID == "" {
			return reject("Scan result does not match this manifest.")
		}
		result.ReportUUID, result.ScannerUUID, result.MimeType = row.UUID, row.RegistrationUUID, mime
		result.Status = row.Status
		if !row.EndTime.IsZero() {
			end := row.EndTime.UTC()
			result.ScannedAt = &end
		}
		if row.Status != job.SuccessStatus.String() || row.EndTime.IsZero() || row.EndTime.After(now) {
			return reject("A successful scan for this digest is required.")
		}
		var report vuln.Report
		if err := json.Unmarshal([]byte(row.Report), &report); err != nil || report.Vulnerabilities == nil {
			return reject("Incomplete vulnerability report.")
		}
		// Trivy reports an empty severity for a successful scan with no
		// vulnerabilities. Require the same corroboration as coverage.
		cleanEmpty := report.Severity == "" && report.Scanner != nil && report.Scanner.Name == "Trivy" &&
			len(report.Vulnerabilities) == 0 && row.MediumCnt == 0 && row.LowCnt == 0 &&
			row.UnknownCnt == 0 && row.NoneCnt == 0 && row.FixableCnt == 0
		if report.Severity.Code() > vuln.Critical.Code() && !cleanEmpty {
			return reject("Incomplete vulnerability report.")
		}
		created, err := time.Parse(time.RFC3339, report.GeneratedAt)
		if err != nil || created.After(now) {
			return reject("Invalid scan timestamp.")
		}
		created = created.UTC()
		result.GeneratedAt = &created
		var critical, high int64
		for _, item := range report.Vulnerabilities {
			if item == nil {
				return reject("Incomplete vulnerability report.")
			}
			switch item.Severity {
			case vuln.High:
				high++
			case vuln.Critical:
				critical++
			}
		}
		// The ORM maps legacy NULL counters to zero. Require a fresh scan
		// when such a report contains elevated findings that cannot reconcile.
		if row.CriticalCnt != critical || row.HighCnt != high ||
			(report.Severity == vuln.Critical && critical == 0) ||
			(report.Severity == vuln.High && high == 0) {
			return reject("Inconsistent scan counts. Rescan this manifest.")
		}
		for _, p := range policies {
			if now.Sub(created) >= p.age || now.Sub(row.EndTime) >= p.age {
				return reject("The vulnerability scan has expired.")
			}
			for _, finding := range report.Vulnerabilities {
				if !p.accepts(finding, art.Digest, now) {
					return reject("A finding violates the vulnerability policy.")
				}
				if finding.Severity.Code() >= p.DenyAt.Code() && (!p.FixableOnly || strings.TrimSpace(finding.FixVersion) != "") {
					until := p.expiry[findingKey{art.Digest, finding.ID, finding.Package, finding.Version}].UTC()
					if result.ExceptionUntil == nil || until.Before(*result.ExceptionUntil) {
						result.ExceptionUntil = &until
					}
				}
			}
		}
		result.Policy = "allow"
		result.Reason = "The selected scan satisfies this additional policy."
		return result
	}
	return reject("No vulnerability report for this digest.")
}

func (p *rule) accepts(item *vuln.VulnerabilityItem, digest string, now time.Time) bool {
	if item == nil || strings.TrimSpace(item.ID) == "" || p.denied[item.ID] || item.Severity == vuln.Unknown || item.Severity.Code() > vuln.Critical.Code() {
		return false
	}
	if item.Severity.Code() < p.DenyAt.Code() || (p.FixableOnly && strings.TrimSpace(item.FixVersion) == "") {
		return true
	}
	return now.Before(p.expiry[findingKey{digest, item.ID, item.Package, item.Version}])
}
