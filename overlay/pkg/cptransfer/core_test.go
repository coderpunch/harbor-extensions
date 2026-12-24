// SPDX-License-Identifier: Apache-2.0

package cptransfer

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/jobservice/api"
	"github.com/goharbor/harbor/src/jobservice/core"
	"github.com/goharbor/harbor/src/jobservice/job"
)

const jobID = "0123456789abcdef01234567"
const otherID = "1123456789abcdef01234567"

// Exercise Harbor's actual router, secret authenticator and API response types.
// Only the Redis-backed controller is replaced.
type jobController struct {
	core.Interface
	requests chan *job.RequestBody
	stops    chan string
}

func (c *jobController) LaunchJob(req *job.Request) (*job.Stats, error) {
	if err := (&Job{}).Validate(req.Job.Parameters); err != nil {
		return nil, err
	}
	c.requests <- req.Job
	return c.GetJob(jobID)
}

func (c *jobController) GetJob(id string) (*job.Stats, error) {
	info := &job.StatsInfo{JobID: id, Status: "Scheduled", JobName: JobName, JobKind: job.KindPeriodic,
		CronSpec: "0 30 2 * * *", Parameters: job.Parameters{"profile": "demo", "fingerprint": "private"}}
	if id == otherID {
		info.JobName = "unrelated"
	}
	return &job.Stats{Info: info}, nil
}

func (c *jobController) StopJob(id string) error {
	c.stops <- id
	return nil
}

func TestNativeTransferAPI(t *testing.T) {
	configure(t, bundle)
	t.Setenv("CORE_SECRET", "fixture")
	c := &jobController{requests: make(chan *job.RequestBody, 4), stops: make(chan string, 4)}
	server := httptest.NewServer(api.NewBaseRouter(api.NewDefaultHandler(c), &api.SecretAuthenticator{}))
	defer server.Close()
	t.Setenv("JOBSERVICE_URL", server.URL)
	ctx := t.Context()
	for _, cron := range []string{"", "0 30 2 * * *"} {
		id, err := Submit(ctx, "demo", cron)
		require.NoError(t, err)
		require.Equal(t, jobID, id)
		req := <-c.requests
		require.Equal(t, JobName, req.Name)
		require.Empty(t, req.StatusHook)
		require.Len(t, req.Parameters, 2)
		require.Equal(t, "demo", req.Parameters["profile"])
		require.Regexp(t, `^[a-f0-9]{64}$`, req.Parameters["fingerprint"])
		require.Equal(t, cron, req.Metadata.Cron)
		if cron == "" {
			require.Equal(t, job.KindGeneric, req.Metadata.JobKind)
			require.True(t, req.Metadata.IsUnique)
		} else {
			require.Equal(t, job.KindPeriodic, req.Metadata.JobKind)
		}
	}
	for _, bad := range []string{"* * * * * *", "0 * *", "0 0 0 30 2 *", "0 60 * * * *", "@daily"} {
		_, err := Submit(ctx, "demo", bad)
		require.ErrorIs(t, err, errCron)
	}
	_, err := Submit(ctx, "missing", "")
	require.ErrorIs(t, err, errChanged)
	require.Empty(t, c.requests)
	configure(t, `{"profiles":[]}`)
	got, err := Status(ctx, jobID)
	require.NoError(t, err)
	require.Equal(t, &JobStatus{JobID: jobID, Profile: "demo", Status: "Scheduled", Cron: "0 30 2 * * *"}, got)
	for _, id := range []string{otherID, "../config", jobID + "/log", jobID + "?redirect=true"} {
		require.ErrorIs(t, Stop(ctx, id), errUnknownJob)
	}
	require.Empty(t, c.stops)
	require.NoError(t, Stop(ctx, jobID))
	require.Equal(t, jobID, <-c.stops)
	t.Setenv("CORE_SECRET", "")
	require.ErrorIs(t, Stop(ctx, jobID), errJobService)
	require.Empty(t, c.stops)
}

func TestRejectJobserviceRedirect(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	configure(t, bundle)
	t.Setenv("CORE_SECRET", "fixture")
	t.Setenv("JOBSERVICE_URL", server.URL)
	_, err := Submit(t.Context(), "archive", "")
	require.ErrorIs(t, err, errJobService)
	require.Equal(t, int32(1), requests.Load())
}

func TestExpiredJobDistinguishedFromOutage(t *testing.T) {
	configure(t, bundle)
	t.Setenv("CORE_SECRET", "fixture")
	for _, test := range []struct {
		code int
		want error
	}{{404, ErrMissing}, {503, errJobService}, {403, errJobService}} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(test.code) }))
		t.Setenv("JOBSERVICE_URL", server.URL)
		_, err := Status(t.Context(), jobID)
		server.Close()
		require.ErrorIs(t, err, test.want)
	}
}
