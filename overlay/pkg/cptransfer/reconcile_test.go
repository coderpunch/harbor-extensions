// SPDX-License-Identifier: Apache-2.0

package cptransfer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/goharbor/harbor/src/jobservice/period"
)

const (
	testPolicies = "/api/v1/jobs/cp-transfer/policies"
	testCron     = "0 30 2 * * *"
)

func useJobservice(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	configure(t, bundle)
	t.Setenv("CORE_SECRET", "fixture")
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Setenv("JOBSERVICE_URL", srv.URL)
}

func policyRecord() period.TransferPolicy {
	return period.TransferPolicy{ID: jobID, Profile: "archive", Fingerprint: archiveHash, Cron: testCron}
}

func replyPolicies(w http.ResponseWriter, rows ...period.TransferPolicy) {
	if rows == nil {
		rows = []period.TransferPolicy{}
	}
	_ = json.NewEncoder(w).Encode(period.TransferInventory{Complete: true, Policies: rows})
}

func TestScheduleLostAcknowledgement(t *testing.T) {
	var launches atomic.Int32
	useJobservice(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case testPolicies:
			if launches.Load() == 0 {
				replyPolicies(w)
			} else {
				replyPolicies(w, policyRecord())
			}
		case "/api/v1/jobs":
			if r.Method != http.MethodPost {
				w.WriteHeader(400)
				return
			}
			launches.Add(1)
			// Simulate acceptance followed by a lost HTTP response.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		default:
			w.WriteHeader(404)
		}
	})
	for i := 0; i < 2; i++ {
		id, created, err := Schedule(t.Context(), "archive", testCron, archiveHash)
		require.NoError(t, err)
		require.Equal(t, jobID, id)
		require.False(t, created, "never compensate a recovered policy")
	}
	_, _, err := Schedule(t.Context(), "archive", "0 0 1 * * *", archiveHash)
	require.ErrorIs(t, err, ErrChanged)
	_, _, err = Schedule(t.Context(), "archive", testCron, modelHash)
	require.ErrorIs(t, err, ErrChanged)
	require.Equal(t, int32(1), launches.Load())
}

func TestInventoryUnavailableCannotReleaseHandle(t *testing.T) {
	for _, tc := range []struct {
		name              string
		status, inventory int
		body              string
	}{
		{"legacy-service", 404, 404, ""},
		{"policy-outage", 404, 503, ""},
		{"stats-outage", 503, 200, `{"complete":true,"policies":[]}`},
		{"truncated", 404, 200, `{"complete":true}`},
		{"incomplete", 404, 200, `{"policies":[]}`},
		{"trailing", 404, 200, `{"complete":true,"policies":[]}{}`},
		{"duplicate", 404, 200, `{"complete":false,"complete":true,"policies":[]}`},
		{"malformed", 404, 200, `{"complete":true,"policies":[{}]}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			useJobservice(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					writes.Add(1)
				}
				if r.URL.Path == testPolicies {
					w.WriteHeader(tc.inventory)
					_, _ = fmt.Fprint(w, tc.body)
					return
				}
				w.WriteHeader(tc.status)
			})
			require.ErrorIs(t, RetireSchedule(t.Context(), "archive", jobID, testCron, true, false), errJobService)
			require.Zero(t, writes.Load())
		})
	}
}

func TestRepairOnlyMatchesExactLivePolicy(t *testing.T) {
	for _, tc := range []struct {
		name  string
		rows  []period.TransferPolicy
		want  error
		stops int32
	}{
		{"gone", nil, nil, 0},
		{"another-profile", []period.TransferPolicy{{ID: jobID, Profile: "demo", Fingerprint: modelHash, Cron: testCron}}, ErrChanged, 0},
		{"another-policy", []period.TransferPolicy{{ID: otherID, Profile: "archive", Fingerprint: archiveHash, Cron: testCron}}, ErrChanged, 0},
		{"another-cron", []period.TransferPolicy{{ID: jobID, Profile: "archive", Fingerprint: archiveHash, Cron: "0 0 3 * * *"}}, ErrChanged, 0},
		{"still-live", []period.TransferPolicy{policyRecord()}, errJobService, 1},
		{"duplicate", []period.TransferPolicy{policyRecord(), policyRecord()}, errJobService, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes atomic.Int32
			useJobservice(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == testPolicies {
					replyPolicies(w, tc.rows...)
					return
				}
				if r.Method == http.MethodPost && r.URL.Path == "/api/v1/jobs/"+jobID {
					writes.Add(1)
					w.WriteHeader(204)
					return
				}
				w.WriteHeader(404)
			})
			require.ErrorIs(t, RetireSchedule(t.Context(), "archive", jobID, testCron, true, false), tc.want)
			require.Equal(t, tc.stops, writes.Load())
		})
	}
}
