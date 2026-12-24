// SPDX-License-Identifier: Apache-2.0

package period

import (
	"strconv"
	"testing"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/stretchr/testify/require"

	comUtils "github.com/goharbor/harbor/src/common/utils"
)

func TestSpreadConfig(t *testing.T) {
	for raw, expected := range map[string]uint32{"": 0, "0": 0, "20": 20, "59": 59} {
		got, err := parseSpreadSeconds(raw)
		require.NoError(t, err)
		require.Equal(t, expected, got)
	}
	for _, raw := range []string{"-1", "60", "256", "3s", " 2"} {
		_, err := parseSpreadSeconds(raw)
		require.Error(t, err)
	}
}

func TestSpreadPreservesSeconds(t *testing.T) {
	for _, raw := range []string{"17", "0,30", "*/10", "*"} {
		s, err := comUtils.CronParser().Parse(raw + " * * * * *")
		require.NoError(t, err)
		require.Same(t, s, spreadSchedule(s, "policy-1", 59))
	}
	interval := cron.Every(time.Minute)
	require.Equal(t, interval, spreadSchedule(interval, "policy-1", 59))
	s, err := comUtils.CronParser().Parse("0 * * * * *")
	require.NoError(t, err)
	require.Same(t, s, spreadSchedule(s, "policy-1", 0))
	require.Same(t, s, spreadSchedule(s, "", 59))
}

func TestSpreadWindowsAndExecution(t *testing.T) {
	p := &Policy{ID: "policy-1", CronSpec: "0 * * * * *", JobParameters: map[string]any{"key": "value"}}
	start := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	tick := start.Add(time.Second)
	for range 2 {
		s, err := comUtils.CronParser().Parse(p.CronSpec)
		require.NoError(t, err)
		shifted := spreadSchedule(s, p.ID, 59)
		require.Equal(t, start, s.Next(start.Add(-time.Second)))
		require.Empty(t, fireTimes(shifted, start.Add(-time.Second), tick))
		require.Empty(t, fireTimes(shifted, tick, tick.Add(time.Minute)))
		times := fireTimes(shifted, start, tick.Add(time.Minute))
		require.Equal(t, []time.Time{tick}, times)
		epoch := times[0].Unix()
		params := cloneParameters(p.JobParameters, epoch)
		mark := strconv.FormatInt(epoch, 10)
		require.Equal(t, mark, params[PeriodicExecutionMark])
		require.NotContains(t, p.JobParameters, PeriodicExecutionMark)
		info := (&enqueuer{}).createExecution(p, epoch).Info
		require.Equal(t, p.ID+"@"+mark, info.JobID)
		require.Equal(t, p.CronSpec, info.CronSpec)
		require.Equal(t, epoch, info.RunAt)
	}
}

func TestSpreadCalendarAndBounds(t *testing.T) {
	from := time.Date(2026, 12, 31, 23, 59, 59, 0, time.UTC)
	s, err := comUtils.CronParser().Parse("0 0 0 1 1 *")
	require.NoError(t, err)
	seen := map[int]bool{}
	for i := range 200 {
		next := spreadSchedule(s, strconv.Itoa(i), 15).Next(from)
		require.Equal(t, from.Add(time.Second), next.Truncate(time.Minute))
		require.LessOrEqual(t, next.Second(), 15)
		seen[next.Second()] = true
	}
	require.Len(t, seen, 16)
	impossible, err := comUtils.CronParser().Parse("0 0 0 30 2 *")
	require.NoError(t, err)
	require.Empty(t, fireTimes(spreadSchedule(impossible, "policy-1", 59), from, from.Add(enqueuerHorizon)))
}
