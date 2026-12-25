// SPDX-License-Identifier: Apache-2.0

package cptransfer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	commonhttp "github.com/goharbor/harbor/src/common/http"
	"github.com/goharbor/harbor/src/common/http/modifier/auth"
	"github.com/goharbor/harbor/src/common/utils"
	"github.com/goharbor/harbor/src/jobservice/job"
	"github.com/goharbor/harbor/src/lib/config"
)

var (
	// ErrMissing means Jobservice no longer retains a job record.
	ErrMissing    = errors.New("transfer record missing")
	validID       = regexp.MustCompile(`^[0-9a-f]{24}(@[1-9][0-9]{0,18})?$`)
	errJobService = errors.New("transfer jobservice request failed")
	errUnknownJob = errors.New("unknown transfer job")
	errCron       = errors.New("expected a reachable six-field UTC cron schedule beginning with 0")
)

// JobStatus omits job parameters, errors and internal URLs.
type JobStatus struct {
	JobID       string `json:"job_id"`
	Status      string `json:"status"`
	Profile     string `json:"profile"`
	Cron        string `json:"cron"`
	fingerprint string
	periodic    bool
}

// Matches reports whether the job was submitted for this exact profile.
// Keep obsolete job fingerprints out of the administration response.
func (s JobStatus) Matches(p Profile) bool {
	return s.Profile == p.Name && p.Fingerprint != "" && s.fingerprint == p.Fingerprint
}

// Submit queues only the exact profile the administrator reviewed. The worker
// checks the same fingerprint again when accepting and executing the job.
func Submit(ctx context.Context, name, cron, reviewed string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	p, err := lookup(name)
	if err != nil {
		return "", err
	}
	if reviewed != p.fingerprint() {
		return "", ErrChanged
	}
	meta := &job.Metadata{JobKind: job.KindGeneric, IsUnique: true}
	if cron != "" {
		parts := strings.Fields(cron)
		if len(cron) > 256 || len(parts) != 6 || parts[0] != "0" {
			return "", errCron
		}
		cron = strings.Join(parts, " ")
		schedule, err := utils.CronParser().Parse(cron)
		if err != nil || !utils.IsCronReachable(schedule) {
			return "", errCron
		}
		meta = &job.Metadata{JobKind: job.KindPeriodic, Cron: cron}
	}
	req := job.Request{Job: &job.RequestBody{
		Name:       JobName,
		Metadata:   meta,
		Parameters: job.Parameters{"profile": name, "fingerprint": reviewed},
	}}
	info, err := call(ctx, http.MethodPost, "", req, http.StatusAccepted)
	if err != nil {
		return "", err
	}
	if info.JobName != JobName || !validID.MatchString(info.JobID) {
		return "", errJobService
	}
	return info.JobID, nil
}

// Status also works for a retired profile, so operators can stop stale schedules.
func Status(ctx context.Context, jobID string) (*JobStatus, error) {
	if !validID.MatchString(jobID) {
		return nil, errUnknownJob
	}
	info, err := call(ctx, http.MethodGet, "/"+jobID, nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	name, _ := info.Parameters["profile"].(string)
	if info.JobID != jobID || info.JobName != JobName || !validName.MatchString(name) || job.Status(info.Status).Validate() != nil {
		return nil, errUnknownJob
	}
	fingerprint, _ := info.Parameters["fingerprint"].(string)
	return &JobStatus{JobID: jobID, Status: info.Status, Profile: name, Cron: info.CronSpec, fingerprint: fingerprint, periodic: info.JobKind == job.KindPeriodic}, nil
}

// Stop checks the job's identity before asking Harbor to stop it or unschedule it.
func Stop(ctx context.Context, jobID string) error {
	if _, err := Status(ctx, jobID); err != nil {
		return err
	}
	_, err := call(ctx, http.MethodPost, "/"+jobID, job.ActionRequest{Action: string(job.StopCommand)}, http.StatusNoContent)
	return err
}

func call(ctx context.Context, method, path string, payload any, expected int) (*job.StatsInfo, error) {
	b, err := rawCall(ctx, method, path, payload, expected)
	if err != nil || expected == http.StatusNoContent {
		return nil, err
	}
	var stats job.Stats
	if json.Unmarshal(b, &stats) != nil || stats.Info == nil {
		return nil, errJobService
	}
	return stats.Info, nil
}

// Harbor's common job client has no single-job status method. Use its native
// transport and authorization with request deadlines and redirects disabled.
func rawCall(ctx context.Context, method, path string, payload any, expected int) ([]byte, error) {
	if os.Getenv(configEnv) == "" {
		return nil, errDisabled
	}
	endpoint := strings.TrimRight(config.InternalJobServiceURL(), "/")
	secret := config.CoreSecret()
	if endpoint == "" || secret == "" {
		return nil, errJobService
	}
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, errJobService
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint+"/api/v1/jobs"+path, body)
	if err != nil {
		return nil, errJobService
	}
	req.Header.Set("Content-Type", "application/json")
	client := commonhttp.NewClient(&http.Client{
		Transport:     commonhttp.GetHTTPTransport(),
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, auth.NewSecretAuthorizer(secret))
	resp, err := client.Do(req)
	if err != nil {
		return nil, errJobService
	}
	defer resp.Body.Close()
	if method == http.MethodGet && resp.StatusCode == http.StatusNotFound {
		return nil, ErrMissing
	}
	if resp.StatusCode != expected {
		return nil, errJobService
	}
	if expected == http.StatusNoContent {
		return nil, nil
	}
	const maxBytes = 4 << 20
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil || len(b) > maxBytes {
		return nil, errJobService
	}
	return b, nil
}
