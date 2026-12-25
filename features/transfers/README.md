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
   digest and [approved model manifest](../model-sync/README.md#configure-a-profile)
   with reviewed values. Remove unused profiles.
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

Open **Registry tools → Features → Transfers** as a system administrator.
Review the source, revision and destination on the card and in the confirmation.
Model previews show the source, commit, target, selected files, object IDs,
sizes, licenses and manifest digest from the locally mounted profile. The
profile fingerprint binds this whole selection. Jobservice resolves Hub
metadata on every run and rejects drift before downloading any files.

SFTP previews identify the registry tag, direction and optional digest.
The remote endpoint appears as **SFTP archive**. Verify the SFTP host and
directory against the deployment separately. An export without a pinned
digest reads the tag as it exists when the job runs. Pin the digest when
the reviewed image must remain fixed.

Start with one manual run. Check the resulting archive or registry digest.
For a recurring transfer use six UTC cron fields starting with `0`.
For example, `0 30 2 * * *` runs daily at 02:30 UTC. Optional
[job spreading](../scheduling/README.md) can move the start within that
minute. Allow enough time between runs. Harbor limits this queue to one
active transfer per Redis backend and skips automatic retries on ordinary
transfer failures.

### API approval

System administrators can also read `GET /api/cp/v1/features`. Review
`profiles[].preview` and copy `profileFingerprint` from that same entry.
Send it with the top-level `revision` for `run` or `schedule` to
`POST /api/cp/v1/features`. Replace both example values with those from
the reviewed response.

```json
{
  "revision": "1",
  "action": "schedule",
  "profile": "archive-release",
  "profileFingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "schedule": "0 30 2 * * *"
}
```

Use `run` for a manual job, `cancel` to stop a manual job or `stop` to
remove a recurring schedule. Omit the `schedule` field for these actions.
Omit `profileFingerprint` for `cancel` and `stop` so a retired profile's
job can still be stopped.

The database revision covers saved settings. The fingerprint separately
binds the profile name, kind and mounted configuration, including fields
that stay out of the preview. A missing or malformed fingerprint on a
new submission returns HTTP 400. A changed or removed profile or stale
settings revision returns HTTP 409. Refresh and review again before retrying.
Finish upgrading all Jobservice and Core replicas and the Portal before
submitting new jobs. Update API clients to include the fingerprint. Existing scheduled
policies keep their original worker fingerprint.

When Jobservice still has the job record, the Portal warns if an older
manual job or schedule uses a different profile than the current preview.
The API reports these differences as `manual_profile_changed` and
`schedule_profile_changed`. Stop a stale schedule before scheduling the
replacement. Core can compare a live policy even after its job record expires.

A schedule's `Scheduled` status describes the policy. Check execution
results separately. Stopping cancels cooperative work and cannot undo
completed writes. The scheduler removes the exact policy by ID even when
two schedules have the same Redis score.

## Schedule recovery

Keep Jobservice Redis durable. Stop schedules and finish or cancel active
jobs before disabling transfers. After a timeout, refresh **Transfers** and
check recent executions before retrying. Core compares the saved ID in
PostgreSQL with both Jobservice statistics and the Redis policy list.

| Schedule status | What to do |
| --- | --- |
| `Scheduled` | Use Stop before replacing a healthy policy. |
| `Missing` with `schedule_active: true` | Statistics have expired. The policy **can still run**. Repair removes it by its exact ID. |
| `Missing` with `schedule_active: false` | The policy is absent. Repair clears the saved handle. |
| `Stopped` | Repair a stale record after checking for unfinished executions. |
| `Untracked` | A policy exists without a saved handle. Repair retires that policy. Retrying an identical API schedule request with the reviewed fingerprint and cron can also reattach it. |
| `Unavailable` | Leave the schedule alone. Check connectivity, matching Jobservice versions, Redis integrity and conflicting policy IDs. An incomplete inventory or a failed lookup cannot authorize removal. |

To retire a broken schedule, review the ID and use Repair. API clients
send the current `revision`, profile name and exact `schedule_id` from
the latest view to `POST /api/cp/v1/features`, for example

```json
{"revision":"17","action":"repair","profile":"archive-release","scheduleID":"0123456789abcdef01234567"}
```

Core verifies that the policy is absent before committing the change.
The settings history records the administrator, the `repair` action and
the profile. Repair never starts a transfer. Review the current preview
and create the replacement separately. On HTTP 409, refresh and check
for another administrator's changes. On HTTP 503, restore service and
refresh before retrying. Keep the policy inventory endpoint internal.
Jobservice requires Core authentication and rejects ambiguous data and
inventories exceeding 4,096 periodic jobs across all types.

Jobservice reserves one recurring policy per transfer profile. Before a
timed execution it checks that the policy is still live and claims its
scheduled instant once in Redis. Workers reject executions over 23 hours
late or more than five minutes early. A worker crash after the claim can
leave a transfer unfinished. Check the destination before manually retrying.
Neither stopping nor repairing a schedule rolls back remote writes.

## Local checks

Run `features/transfers/test.sh` from the prepared Harbor `src` tree via
its path in the extension checkout. This checks the example profiles,
rejection of changed settings, lost acknowledgements, scheduler outages,
concurrent reservations and removal of colliding Redis entries using test doubles.
The [packaged worker regression](../../integrations/regression/jobs/check.py)
expires statistics, resets a disposable scheduler, verifies audited repairs
and counts the SFTP sessions for a real timed replacement.
