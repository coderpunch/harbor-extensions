# Periodic job spreading

Set `HARBOR_JOB_SPREAD_SECONDS=59` on **every jobservice replica** to spread
minute-aligned periodic work across the minute. An empty or unset value or
`0` retains Harbor's schedule. Values must be decimal integers from 0 to 59.
Invalid values stop startup.

When the only scheduled second is zero, the enqueuer chooses a stable second
from 0 through the configured maximum using FNV-1a of the policy ID. The
minute, hour and calendar fields stay intact. Policies can share a second.
A recreated policy with a new ID may get a different second.

Explicit nonzero seconds, multiple seconds, interval schedules and one-off
jobs keep their original timing. The stored cron expression stays unchanged.
Harbor uses the shifted time for its enqueue window, Redis score, execution
ID and periodic execution marker, so overlapping polls agree.

Coordinate changes across replicas, including when disabling the setting.
Existing queued jobs keep their original timestamps. Choose a quiet period
with no affected jobs due within Harbor's four-minute enqueue horizon to
avoid duplicate runs during a configuration change.

Run `features/scheduling/test.sh` from the patched Harbor `src` directory
using the script's absolute path. No Redis instance is required.
