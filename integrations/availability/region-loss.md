# Automatic recovery after a fenced site loss

Use [recover_region.py](recover_region.py) for one pre-authorized transition
from a healthy writer to a fixed, verified standby. A plan lasts at most
24 hours and covers an exact inventory. It is useful for a release freeze
or a prepared disaster recovery window. If the inventory changes, prepare
a new plan while both sites are healthy. A source outage by itself never
opens the standby.

## Infrastructure requirements

Before enabling recovery, verify all of the following.

- An **independent fencing controller** owns a persistent, exclusive write
  block covering the source installation, every replica, direct storage
  access, administrators, robots and jobs. It prevents the source from
  accepting changes even after power or network service returns. Its release
  requires a separate, authorized recovery operation. A timed lease that
  could reopen the source during a partition is unsafe.
- A **separate replication controller** can prove that the standby durably
  holds the entire recovery point through the last acknowledged source write.
  Both controllers can identify the same commit, including the database,
  registry, account grants, policy and any other mutable state this installation
  requires. If either side cannot prove this, leave the standby closed.
  Ordinary asynchronous Harbor replication cannot provide this guarantee.
- Both controllers can independently confirm their part of the decision
  from durable infrastructure records even with the source offline. Keep
  their trust, network paths and failure domains independent of one another
  and of the watcher. The watcher checks authenticated observations. It
  cannot establish physical isolation or log completeness by itself.
- Maintain one trusted recovery host, a single installation of these tools
  and a durable, private journal volume. Prevent concurrent operators,
  competing automation and changes to either site during the transition.
  Externally isolate client writes until post-checks pass. Keep the direct
  standby API and the anonymous alias probes available to the recovery host.
  The local lock only coordinates this installation.
- Configure [signed DNS and TLS](README.md#regional-failover-with-dns),
  including distinct alias certificates on the two sites. Confirm anonymous
  alias health and the registry token challenge. The watcher uses the same
  BIND tools, conditional CNAME update and HTTPS checks as failover.py.
  Synchronize clocks across the recovery host and the controllers.

For a self-contained Linux appliance with a surviving host, the
[reference controllers](region-controller.md) can retire the original
QEMU guest, seal the disk, verify a full disk replica and produce both
observations. They require exclusive launch and storage control. A
Kubernetes deployment with dedicated PostgreSQL, Redis and S3 can use
the [external backend controllers](ha_controller.md) to verify a cold
checkpoint. Both cluster APIs and all external services must survive.
The infrastructure operators establish the fences and restore the copy
before the watcher verifies fresh observations.

If any condition is unavailable, use [operator-led recovery](README.md#maintenance-failover-and-recovery)
or [isolated cold restore](backup.md). Do not synthesize observations to
pass a gate. Start with the [disposable drill](README.md#regional-drills).

## Prepare a one-use plan

1. Stage [witnesses.example.json](witnesses.example.json) and replace
   both endpoint names, ports, leaf certificate SHA-256 pins and the journal
   location. The watcher also verifies the TLS chain and hostname. Give
   each witness its own certificate and keep the journal on a persistent
   local filesystem supporting exclusive create and fsync. Its absolute
   directory must have mode 0700, be owned by the recovery user and have
   no symlink components. Protect every parent path.
2. Follow the [preparation checks](README.md#guarded-switchover). The
   source must be the healthy writer and current DNS target. The standby
   must be read-only. Pause replication policies, drain jobs and quiesce
   changes while reviewing the inventory. Keep immutable backups.
3. Run the following commands as the recovery user from this directory.
   Set the two administrative usernames and their separate credential
   files beforehand. Store the output in a new private file.

```bash
set -euo pipefail
umask 077
set -C
common=(--route /etc/harbor/recovery/route.json
        --policy /etc/harbor/recovery/witnesses.json)
until_epoch=$(( $(date +%s) + 3600 ))
python3 -I -B recover_region.py "${common[@]}" plan \
  --source harbor-east.example.org --target harbor-west.example.org \
  --until "$until_epoch" > reviewed.json
```

Plan mode needs `HARBOR_SOURCE_USER`, `HARBOR_SOURCE_PASSWORD_FILE`,
`HARBOR_TARGET_USER` and `HARBOR_TARGET_PASSWORD_FILE`. It checks both
direct APIs and the traffic route, compares projects, repositories, tags
and digests, and hashes every accessible manifest and referenced blob.
The reviewed inventory excludes account and configuration state. The
independent checkpoint below must cover these separately.

Review the ticket, direction, expiry, manifest count, inventory digest,
DNS settings, journal path and the two witness identities. The SHA-256
approval binds the plan, including a random ticket. It checks for changes.
Protect the review process and the watcher's host.
Authorize this exact plan and direction independently at both controllers.
Save the reviewed approval separately from the plan file. Reject replacement
plans and revoke any earlier authorization for this source.

## What the controllers must serve

Each authority can use the [private HTTPS publisher](evidence_server.md)
or implement its protocol directly. Serve only the configured role.
On each GET to `/v1/harbor/{kind}/{approval}?nonce={challenge}`, return
204 if no recovery has been authorized for that plan. Otherwise serve
one bounded JSON object with all common fields and only the flag for
that role. Use a fresh observation every time. The file publisher adds
the response challenge itself. Do not include it in the file.

| Field | Value to verify independently |
| --- | --- |
| `kind` | `fence` or `replica`, matching the pinned endpoint |
| `plan` | Reviewed 64-character lowercase hex approval digest |
| `source`, `target` | Exact site names in the plan |
| `inventory` | Verified inventory SHA-256 equal to the reviewed inventory |
| `incident` | Same unique incident identifier on both sides, 64 lowercase hex characters |
| `fenced_at` | Integer Unix second when durable source isolation was established, at or after plan creation |
| `observed` | Integer Unix second of the fresh observation, at or after fencing, never in the future and no more than 30 seconds old |
| `watermark` | Positive integer identifying the final acknowledged source commit on the common ordered log |
| `state` | Same lowercase SHA-256 of the complete recovery checkpoint on each side, established from the installation's trusted storage records |
| `durable_isolation` | Fence authority only. Boolean true confirms an exclusive, persistent source block for this incident and target. |
| `fully_replayed` | Replica authority only. Boolean true confirms durable replay through the final source watermark and matching state. |
| `nonce` | HTTPS response only. Echo the fresh challenge exactly. |

The inventory is the SHA-256 of [inventory(site)](switchover.py) encoded
by [digest](recover_region.py). This maps each project to repositories,
manifest digests and ordered tags. Never substitute this digest for the
complete state digest. Both witnesses must keep independently verifying
the same historical cut point through the final post-check, including
after the new writer opens. Updating an old timestamp without rechecking
the underlying evidence is unsafe.

## Arm the watcher

Install the reviewed file with mode 0600. Supply the approval through an
independent trusted channel. Only the target credentials are needed.

```bash
unset HARBOR_SOURCE_USER HARBOR_SOURCE_PASSWORD_FILE
python3 -I -B recover_region.py "${common[@]}" recover \
  --plan /etc/harbor/recovery/reviewed.json --apply "$RECOVERY_APPROVAL" --watch
```

Without `--watch` this checks once and can still promote. With it, missing
evidence causes a 15-second wait and another check. An invalid response,
lost witness connection, expired approval or safety violation stops the
watcher. The optional [systemd unit](systemd/harbor-recovery.service)
runs the same watcher. Supply the approved digest as `RECOVERY_APPROVAL`
in the protected approval.env file and the target password through the
service credential. Make the TSIG key accessible only to the service
user. Start the unit manually once per approved window. Monitor its exit
and output. It never restarts itself.

After agreement the watcher checks the standby's health, administrative
visibility, read-only write probes and all inventory bytes. It records
a durable one-use marker before the first DNS change, confirms the
checkpoint again, updates the alias conditionally, and probes the
standby through that alias. It rechecks the inventory, write fence, DNS
and witnesses before opening the writer. It checks the alias, writer
state and witnesses afterward. An uncertain writer response or failed
post-check triggers a best-effort re-fence.

## Completion and interruption

Verify the new writer independently, including permissions, pull and a
controlled push, before allowing ordinary client traffic. Leave the old
region externally fenced. Retain all journal markers. Rebuilding or
reverting the journal can lose replay protection.

On error or interruption, keep both regions isolated. Inspect DNS, each
writer, the journal and both independent controllers. A marker indicates
an attempted transition even if no DNS change reached the primary.
Stopping the process cannot undo a request already sent. Inspect the
[durable phase journal](recovery-journal.md) before further action.
Only a separate operator can resume an interrupted pre-writer transition
under the same approval after confirming the current authoritative DNS
target. The normal watcher never resumes a spent plan. Once writer
intent is recorded, continued promotion requires manual reconciliation.
There is no automatic retry, forced takeover or reverse cut. Recover the former
source from the active writer, resolve divergence, then plan a separate
[guarded failback](README.md#regional-failover-with-dns) with both sites
healthy.
