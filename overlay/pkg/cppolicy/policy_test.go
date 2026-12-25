// SPDX-License-Identifier: Apache-2.0

package cppolicy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/common/rbac"
	"github.com/goharbor/harbor/src/common/security"
	"github.com/goharbor/harbor/src/controller/artifact"
	"github.com/goharbor/harbor/src/controller/scan"
	"github.com/goharbor/harbor/src/jobservice/job"
	herrors "github.com/goharbor/harbor/src/lib/errors"
	libhttp "github.com/goharbor/harbor/src/lib/http"
	"github.com/goharbor/harbor/src/pkg/accessory"
	model "github.com/goharbor/harbor/src/pkg/accessory/model"
	dao "github.com/goharbor/harbor/src/pkg/scan/dao/scan"
	v1 "github.com/goharbor/harbor/src/pkg/scan/rest/v1"
	"github.com/goharbor/harbor/src/pkg/scan/vuln"
	secmock "github.com/goharbor/harbor/src/testing/common/security"
	scanmock "github.com/goharbor/harbor/src/testing/controller/scan"
	"github.com/goharbor/harbor/src/testing/mock"
	accmock "github.com/goharbor/harbor/src/testing/pkg/accessory"
)

const testDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
const staging = `{"project":"staging","deny_at":"High","max_scan_age":"24h","fixable_only":true,"deny_ids":["CVE-BLOCKED"],"exceptions":[{"digest":"` + testDigest + `","id":"CVE-OK","package":"foo","version":"1","until":"2025-01-02T00:00:00Z","reason":"reviewed"}]}`
const prod = `{"project":"prod","deny_at":"Medium","max_scan_age":"1h"}`

func load(t *testing.T) rules {
	t.Helper()
	rs, err := parse(strings.NewReader(`{"projects":[` + prod + "," + staging + `]}`))
	require.NoError(t, err)
	return rs
}

func TestConfig(t *testing.T) {
	for _, p := range []string{"", "null", prod + "," + prod,
		strings.Replace(prod, "1h", "0h", 1), strings.Replace(prod, "1h", "one", 1),
		strings.Replace(prod, "Medium", "critical", 1),
		strings.Replace(prod, `"prod"`, `"prod","project":"dev"`, 1),
		strings.Replace(prod, "deny_at", "unknown", 1),
		strings.Replace(staging, "CVE-OK", "CVE-BLOCKED", 1),
		strings.Replace(staging, testDigest, "sha256:wrong", 1),
		strings.Replace(staging, "reviewed", "", 1),
		strings.Replace(staging, "2025-01-02T00:00:00Z", "missing-date", 1)} {
		_, err := parse(strings.NewReader(`{"projects":[` + p + `]}`))
		require.Error(t, err, p)
	}
}

func TestScopedGrant(t *testing.T) {
	p := load(t)["staging"]
	expiry := time.Date(2025, 1, 2, 0, 0, 0, 0, time.UTC)
	before := expiry.Add(-time.Second)
	item := vuln.VulnerabilityItem{ID: "CVE-OK", Package: "foo", Version: "1", FixVersion: "2", Severity: vuln.High}
	require.True(t, p.accepts(&item, testDigest, before))
	require.False(t, p.accepts(&item, testDigest, expiry))
	require.False(t, p.accepts(&item, "other", before))
	for _, edit := range []func(*vuln.VulnerabilityItem){
		func(v *vuln.VulnerabilityItem) { v.ID = "other" },
		func(v *vuln.VulnerabilityItem) { v.Version = "different" },
		func(v *vuln.VulnerabilityItem) { v.Package = "other" },
		func(v *vuln.VulnerabilityItem) { v.Severity = vuln.Unknown },
		func(v *vuln.VulnerabilityItem) { v.Severity = "unexpected" },
	} {
		changed := item
		edit(&changed)
		require.False(t, p.accepts(&changed, testDigest, before))
	}
	item.ID = "unfixed"
	item.FixVersion = ""
	require.True(t, p.accepts(&item, testDigest, before))
	item.ID = "CVE-BLOCKED"
	item.Severity = vuln.Low
	require.False(t, p.accepts(&item, testDigest, before))
}

type result struct {
	native, generic []*dao.Report
	err             error
}

func (r result) GetReport(_ context.Context, _ *artifact.Artifact, mimes []string) ([]*dao.Report, error) {
	if mimes[0] == v1.MimeTypeNativeReport {
		return r.native, r.err
	}
	return r.generic, nil
}

func TestScans(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	rs := load(t)
	art := &artifact.Artifact{}
	art.Digest = testDigest
	scanRow := func(mime string, age time.Duration, findings ...*vuln.VulnerabilityItem) *dao.Report {
		stamp := now.Add(-age)
		severity := vuln.None
		if len(findings) != 0 {
			severity = findings[0].Severity
		}
		data, err := json.Marshal(&vuln.Report{GeneratedAt: stamp.Format(time.RFC3339), Severity: severity, Vulnerabilities: findings})
		require.NoError(t, err)
		return &dao.Report{Digest: testDigest, RegistrationUUID: "scanner-1", UUID: "report-1", MimeType: mime,
			Status: job.SuccessStatus.String(), EndTime: stamp, Report: string(data)}
	}
	clean := scanRow(v1.MimeTypeNativeReport, time.Minute)
	generic := scanRow(v1.MimeTypeGenericVulnerabilityReport, time.Minute)
	findings := scanRow(v1.MimeTypeNativeReport, time.Minute, &vuln.VulnerabilityItem{ID: "a", Severity: vuln.Medium})
	evaluate := func(rows result, project, origin string) error {
		return checkReports(t.Context(), rows, art, rs.matching(project, origin), now)
	}
	require.NoError(t, evaluate(result{native: []*dao.Report{clean}}, "prod", ""))
	require.NoError(t, evaluate(result{generic: []*dao.Report{generic}}, "prod", ""))
	trivy := *generic
	trivy.Report = `{"scanner":{"name":"Trivy"},"severity":"","generated_at":"` + now.Format(time.RFC3339) + `","vulnerabilities":[]}`
	require.NoError(t, evaluate(result{generic: []*dao.Report{&trivy}}, "prod", ""))
	trivy.UnknownCnt = 1
	require.Error(t, evaluate(result{generic: []*dao.Report{&trivy}}, "prod", ""))
	trivy.UnknownCnt = 0
	trivy.Report = strings.Replace(trivy.Report, `[]`, `[{"id":"a","severity":"Low"}]`, 1)
	require.Error(t, evaluate(result{generic: []*dao.Report{&trivy}}, "prod", ""))
	require.NoError(t, evaluate(result{native: []*dao.Report{findings}}, "staging", ""))
	require.Error(t, evaluate(result{native: []*dao.Report{findings}}, "staging", "prod"))
	require.Error(t, evaluate(result{native: []*dao.Report{findings}}, "prod", "staging"))
	require.Error(t, evaluate(result{}, "prod", ""))
	require.Error(t, evaluate(result{err: errors.New("unavailable"), generic: []*dao.Report{generic}}, "prod", ""))
	old := scanRow(v1.MimeTypeNativeReport, time.Hour)
	old.EndTime = clean.EndTime
	require.Error(t, evaluate(result{native: []*dao.Report{old}}, "prod", ""))
	require.Error(t, evaluate(result{native: []*dao.Report{clean, clean}}, "prod", ""))
	for name, edit := range map[string]func(*dao.Report){
		"status":    func(r *dao.Report) { r.Status = "Running" },
		"malformed": func(r *dao.Report) { r.Report = "{" },
		"no findings list": func(r *dao.Report) {
			r.Report = `{"severity":"None","generated_at":"` + now.Format(time.RFC3339) + `"}`
		},
		"no scanner":   func(r *dao.Report) { r.RegistrationUUID = "" },
		"no report ID": func(r *dao.Report) { r.UUID = "" },
		"no severity":  func(r *dao.Report) { r.Report = strings.Replace(r.Report, `"None"`, `""`, 1) },
		"missing high": func(r *dao.Report) { r.Report = strings.Replace(r.Report, `"None"`, `"High"`, 1) },
		"stale":        func(r *dao.Report) { r.EndTime = now.Add(-time.Hour) },
		"future":       func(r *dao.Report) { r.EndTime = now.Add(time.Minute) },
		"other digest": func(r *dao.Report) { r.Digest = "wrong" },
		"other mime":   func(r *dao.Report) { r.MimeType = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			row := *clean
			edit(&row)
			err := evaluate(result{native: []*dao.Report{&row}, generic: []*dao.Report{generic}}, "prod", "")
			require.True(t, herrors.IsErr(err, herrors.PROJECTPOLICYVIOLATION))
		})
	}
}

func TestRegistryPolicy(t *testing.T) {
	saved, oldAcc, oldScan := active, accessory.Mgr, scan.DefaultController
	t.Cleanup(func() { active = saved; accessory.Mgr = oldAcc; scan.DefaultController = oldScan })
	active = load(t)
	art := &artifact.Artifact{}
	art.ID, art.ProjectID, art.Digest, art.RepositoryName = 1, 2, testDigest, "demo/app"
	acc := accmock.NewManager(t)
	accessory.Mgr = acc
	mock.OnAnything(acc, "List").Return([]model.Accessory{}, nil).Once()
	sc := scanmock.NewController(t)
	scan.DefaultController = sc
	mock.OnAnything(sc, "GetReport").Return(nil, nil).Twice()
	req := httptest.NewRequest(http.MethodHead, "/v2/demo/app/manifests/latest", nil)
	req.Header.Set("User-Agent", "cosign")
	require.NoError(t, Check(req, "demo/app", "", art))
	require.True(t, Restricted("prod"))
	require.False(t, Restricted("demo"))
	err := Check(req, "demo/app", "prod", art)
	require.Error(t, err)
	rr := httptest.NewRecorder()
	libhttp.SendError(rr, err)
	require.Equal(t, http.StatusPreconditionFailed, rr.Code)
	sec := &secmock.Context{}
	mock.OnAnything(sec, "Name").Return("v2token")
	sec.On("Can", mock.Anything, rbac.ActionScannerPull, mock.Anything).Return(true)
	require.NoError(t, Check(req.WithContext(security.NewContext(req.Context(), sec)), "demo/app", "prod", art))
	art.ManifestMediaType = "application/vnd.oci.image.index.v1+json"
	require.NoError(t, Check(req, "demo/app", "prod", art))
}

func TestAssessmentMatchesManifestDecision(t *testing.T) {
	// The two MIME types deliberately conflict on the same digest. An older
	// or failing native report must not be displaced by the clean generic one.
	old := active
	active = load(t)
	t.Cleanup(func() { active = old })
	now := time.Date(2025, 1, 1, 23, 0, 0, 0, time.UTC)
	art := &artifact.Artifact{}
	art.RepositoryName, art.Digest = "staging/app", testDigest
	makeRow := func(mime string, items ...*vuln.VulnerabilityItem) *dao.Report {
		severity := vuln.None
		if len(items) != 0 {
			severity = items[0].Severity
		}
		data, err := json.Marshal(&vuln.Report{GeneratedAt: now.Add(-time.Minute).Format(time.RFC3339), Severity: severity, Vulnerabilities: items})
		require.NoError(t, err)
		return &dao.Report{Digest: testDigest, RegistrationUUID: "scanner-1", UUID: "report-1", MimeType: mime,
			Status: job.SuccessStatus.String(), EndTime: now, Report: string(data)}
	}
	clean := makeRow(v1.MimeTypeGenericVulnerabilityReport)
	blocked := makeRow(v1.MimeTypeNativeReport, &vuln.VulnerabilityItem{ID: "CVE-BLOCKED", Severity: vuln.Low})
	scoped := makeRow(v1.MimeTypeNativeReport, &vuln.VulnerabilityItem{ID: "CVE-OK", Severity: vuln.High, Package: "foo", Version: "1", FixVersion: "2"})
	scoped.HighCnt = 1
	eval := func(source result, at time.Time, expect string) Assessment {
		rules := active.matching("staging", "")
		d := assessReports(t.Context(), source, art, rules, at)
		require.Equal(t, expect, d.Policy, d.Reason)
		require.Equal(t, at, d.EvaluatedAt)
		require.Equal(t, d.Policy == "allow", checkReports(t.Context(), source, art, rules, at) == nil)
		return d
	}
	rows := result{native: []*dao.Report{blocked}, generic: []*dao.Report{clean}}
	d := eval(rows, now, "deny")
	require.Equal(t, v1.MimeTypeNativeReport, d.MimeType)
	require.Equal(t, "scanner-1", d.ScannerUUID)
	require.Equal(t, "report-1", d.ReportUUID)
	require.Equal(t, now, *d.ScannedAt)
	require.Equal(t, now.Add(-time.Minute), *d.GeneratedAt)
	require.Equal(t, "High", d.DenyAt)
	require.Equal(t, "24h", d.MaxScanAge)
	require.True(t, d.FixableOnly)
	rows.native = nil
	require.Equal(t, v1.MimeTypeGenericVulnerabilityReport, eval(rows, now, "allow").MimeType)
	rows.native = []*dao.Report{scoped}
	grant := eval(rows, now, "allow")
	require.Equal(t, now.Add(time.Hour), *grant.ExceptionUntil)
	eval(rows, now.Add(time.Hour), "deny")
	scoped.CriticalCnt = 1
	scoped.HighCnt = 0
	require.Contains(t, eval(rows, now, "deny").Reason, "Inconsistent")
	rows.native = nil
	require.Contains(t, eval(rows, now.Add(24*time.Hour-time.Second), "deny").Reason, "expired")
	clean.EndTime = now.Add(-24 * time.Hour)
	require.Contains(t, eval(rows, now, "deny").Reason, "expired")
	rows.err = errors.New("scanner failure")
	require.Contains(t, eval(rows, now, "deny").Reason, "unavailable")
	art.RepositoryName = "free/app"
	require.Equal(t, "unconfigured", Assess(t.Context(), art).Policy)
}
