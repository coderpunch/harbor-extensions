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
		data, err := json.Marshal(&vuln.Report{GeneratedAt: stamp.Format(time.RFC3339), Vulnerabilities: findings})
		require.NoError(t, err)
		return &dao.Report{Digest: testDigest, MimeType: mime, Status: job.SuccessStatus.String(), EndTime: stamp, Report: string(data)}
	}
	clean := scanRow(v1.MimeTypeNativeReport, time.Minute)
	generic := scanRow(v1.MimeTypeGenericVulnerabilityReport, time.Minute)
	findings := scanRow(v1.MimeTypeNativeReport, time.Minute, &vuln.VulnerabilityItem{ID: "a", Severity: vuln.Medium})
	evaluate := func(rows result, project, origin string) error {
		return checkReports(t.Context(), rows, art, rs.matching(project, origin), now)
	}
	require.NoError(t, evaluate(result{native: []*dao.Report{clean}}, "prod", ""))
	require.NoError(t, evaluate(result{generic: []*dao.Report{generic}}, "prod", ""))
	require.NoError(t, evaluate(result{native: []*dao.Report{findings}}, "staging", ""))
	require.Error(t, evaluate(result{native: []*dao.Report{findings}}, "staging", "prod"))
	require.Error(t, evaluate(result{native: []*dao.Report{findings}}, "prod", "staging"))
	require.Error(t, evaluate(result{}, "prod", ""))
	require.Error(t, evaluate(result{err: errors.New("unavailable"), generic: []*dao.Report{generic}}, "prod", ""))
	old := scanRow(v1.MimeTypeNativeReport, time.Hour)
	old.EndTime = clean.EndTime
	require.Error(t, evaluate(result{native: []*dao.Report{old}}, "prod", ""))
	for name, edit := range map[string]func(*dao.Report){
		"status":           func(r *dao.Report) { r.Status = "Running" },
		"malformed":        func(r *dao.Report) { r.Report = "{" },
		"no findings list": func(r *dao.Report) { r.Report = `{"generated_at":"` + now.Format(time.RFC3339) + `"}` },
		"stale":            func(r *dao.Report) { r.EndTime = now.Add(-time.Hour) },
		"future":           func(r *dao.Report) { r.EndTime = now.Add(time.Minute) },
		"other digest":     func(r *dao.Report) { r.Digest = "wrong" },
		"other mime":       func(r *dao.Report) { r.MimeType = "invalid" },
	} {
		t.Run(name, func(t *testing.T) {
			row := *clean
			edit(&row)
			err := evaluate(result{native: []*dao.Report{clean, &row}, generic: []*dao.Report{generic}}, "prod", "")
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
