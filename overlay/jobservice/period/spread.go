// SPDX-License-Identifier: Apache-2.0

package period

import (
	"fmt"
	"hash/fnv"
	"log"
	"os"
	"strconv"

	"github.com/robfig/cron/v3"
)

var jobSpreadSeconds uint32

func init() {
	seconds, err := parseSpreadSeconds(os.Getenv("HARBOR_JOB_SPREAD_SECONDS"))
	if err != nil {
		log.Fatal(err)
	}
	jobSpreadSeconds = seconds
}

func parseSpreadSeconds(s string) (uint32, error) {
	if s == "" {
		return 0, nil
	}
	seconds, err := strconv.ParseUint(s, 10, 8)
	if err != nil || seconds > 59 {
		return 0, fmt.Errorf("HARBOR_JOB_SPREAD_SECONDS must be an integer from 0 to 59")
	}
	return uint32(seconds), nil
}

// Apply the offset before cron searches for times. This keeps both limits of
// the enqueue window exclusive even when a poll happens within a shifted minute.
func spreadSchedule(schedule cron.Schedule, id string, maxSeconds uint32) cron.Schedule {
	spec, ok := schedule.(*cron.SpecSchedule)
	if !ok || maxSeconds == 0 || id == "" || spec.Second != 1 {
		return schedule
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(id))
	shifted := *spec
	shifted.Second = uint64(1) << (h.Sum32() % (maxSeconds + 1))
	return &shifted
}
