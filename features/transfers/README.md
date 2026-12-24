# Transfer profiles

Harbor administrators can queue an [SFTP transfer](../sftp/README.md) or
[Hugging Face model sync](../model-sync/README.md) and manage repeating
jobs through the Transfers tab. Every run uses Harbor Jobservice's
`CP_TRANSFER` queue. Transfers are disabled by default.

## Operator setup

1. Install the matching extended Core, Jobservice and portal images. Enable
   `HARBOR_FEATURE_MANAGEMENT=true` on Core for the administrative API.
2. Copy [the example profile file](../../overlay/pkg/cptransfer/testdata/profiles.json).
   Replace the example registry names, repositories, host key, archive
   digest and model commit with reviewed values. Remove unused profiles.
   Profile names must be unique. Use 1–64 ASCII letters, digits, dots,
   underscores or hyphens, starting with a letter or digit.
3. Mount the same JSON file read-only on Core and **every** Jobservice
   replica. Set `HARBOR_TRANSFER_CONFIG` to its path on each. The limit is
   1 MiB. A malformed entry prevents loading the entire bundle.
4. Mount the robot JSON files, private keys, optional trust anchors and Hub
   tokens at the configured paths **only on Jobservice**. Give each robot
   access to the intended project and operations. Allow the workers to
   reach only the required destinations and size temporary storage for
   the configured archive or model limits.

Core sends only the profile name and a SHA-256 fingerprint as parameters.
Jobservice validates against the mounted file at submission and again on
execution. Transfer settings stay out of job parameters. Replacing the
contents of a credential file at the same path allows rotation. A change
to the profile, even reordering fields in its config object, can invalidate
existing jobs. Stop the schedule, update every mount and schedule it again.

## Run and monitor

Start with one manual run. Check the resulting archive or registry digest.
For a recurring transfer use six UTC cron fields starting with `0`.
For example, `0 30 2 * * *` runs daily at 02:30 UTC. Optional
[job spreading](../scheduling/README.md) can move the start within that
minute. Allow enough time between runs. Harbor limits this queue to one
active transfer per Redis backend and skips automatic retries on ordinary
transfer failures.

System administrators can also read `GET /api/cp/v1/features` and send
JSON to `POST /api/cp/v1/features`. Use the latest returned revision for
each write. An example request body follows.

```json
{
  "revision": "1",
  "action": "schedule",
  "profile": "archive-release",
  "schedule": "0 30 2 * * *"
}
```

Use `run` for a manual job, `cancel` to stop a manual job or `stop` to
remove a recurring schedule. Omit the `schedule` field for these actions.
A schedule's `Scheduled` status describes the policy. Check execution
results separately. Stopping cancels cooperative work and cannot undo
completed writes. The scheduler removes the exact policy by ID even when
two schedules have the same Redis score.

Before disabling transfers, stop recurring schedules and cancel or finish
active jobs. Keep Jobservice Redis durable. Its native periodic policies
are stored there. The administrative settings retain job IDs but cannot
rebuild lost Redis policies. If a request times out, inspect the queue and
refresh the current state before trying again.

## Local checks

Run `features/transfers/test.sh` from the prepared Harbor `src` tree via
its path in the extension checkout. This checks the example profiles,
rejection of changed settings, stop handling, the authenticated native HTTP
router and safe removal of colliding Redis entries using local test doubles.
The adapter suites exercise the actual file and network protocols.
