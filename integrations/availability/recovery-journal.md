# Inspect and resume a regional recovery

Use this procedure only for an interrupted
[regional recovery](region-loss.md). The normal watcher never resumes
a spent plan. A separate operator can authorize one attempt to continue
the same cut before any request to open the writer.

## Check the interruption

1. Keep external writes blocked at both sites and leave the old writer
   durably fenced. Stop competing watchers and operators. Check the
   recovery host, filesystem, clocks and both independent controllers.
   If another promotion or manual change could have occurred, stop here.
2. Use the original service account, installation, journal volume, policy,
   DNS configuration and reviewed plan. Check the files against your
   protected copies. Never remove, edit or restore an earlier version of
   any marker to enable a retry.
3. Inspect the local phase. This command uses the transition lock and
   reads local files only. It needs no Harbor credentials, DNS key access
   or witness connectivity.

```bash
set -euo pipefail
umask 077
common=(--route /etc/harbor/recovery/route.json
        --policy /etc/harbor/recovery/witnesses.json)
reviewed=/etc/harbor/recovery/reviewed.json
python3 -I -B recover_region.py "${common[@]}" status --plan "$reviewed"
```

Compare the displayed approval with the one retained independently.
Check the source, target, incident, watermark and complete checkpoint
digest with both controllers. The local report describes the last phase
recorded by the watcher. Verify current DNS and both sites independently.

| Phase | Meaning | Operator action |
| --- | --- | --- |
| `unused` | No marker exists for this approval. | Check that the original journal is intact. If no cut began, follow the normal watcher procedure. |
| `dns-intent` | Both witnesses agreed and the standby passed verification. The DNS request might already have committed. | Confirm which site owns the CNAME. Either original site can be the current destination. |
| `routed` | The authoritative CNAME was observed on the standby. | Only the standby can be the confirmed DNS destination. Stop if DNS reverted. |
| `writer-intent` | The watcher reached its irreversible boundary. A writer request may have succeeded, timed out or been followed by a re-fence. | No resume. Reconcile both sites, DNS and controllers under external isolation. |
| `verified` | The watcher observed successful checks after opening the writer. | No resume. Confirm the live state and final command result before releasing traffic. A later failure, including a marker flush error, can trigger a re-fence. |

An expired approval, unreadable marker, missing intermediate phase or
marker from a version without phase tracking requires manual investigation.
A missing marker alone cannot distinguish a new plan from lost storage.

## Continue only before writer intent

For `dns-intent` and `routed`, proceed only after verifying the original
source fence remains in force, the standby is still read-only and neither
site accepted changes. Wait for any prior DNS request to settle. Independently
query the configured authoritative primary using TSIG and record the
current CNAME destination without a trailing dot. Confirm the reviewed
plan is still within its original window and both controllers are still
serving the same checkpoint.

Set `CONFIRMED_DNS_TARGET` to that observed hostname. Supply
`RECOVERY_APPROVAL` from the independent approval record, along with
`HARBOR_TARGET_USER` and `HARBOR_TARGET_PASSWORD_FILE` for the standby.
This command can change DNS and open the writer.

```bash
python3 -I -B recover_region.py "${common[@]}" resume \
  --plan "$reviewed" --apply "$RECOVERY_APPROVAL" --confirm "$CONFIRMED_DNS_TARGET"
```

Resume makes one attempt. It requires the exact reviewed plan, matching
authoritative DNS, and fresh observations from both witnesses for the
original incident, fencing time, state digest and watermark. It repeats
the standby health, permissions, write-denial, inventory, manifest and
blob checks. It issues a conditional DNS update only if the primary still
points to the original source. It then checks the public alias and repeats
the fence and witness checks before opening the writer.

If a check fails, keep both sites externally isolated. Do not put this
command in a retry loop. After success, perform the independent
[completion checks](region-loss.md#completion-and-interruption).

## Storage guarantees

The original plan marker and each later phase file are created exclusively
under the approval digest in the protected journal. The watcher flushes
the file and its parent directory before the next step. The first marker
retains the original name so older watchers also refuse automatic replay.
Each marker binds the plan, target, phase and checkpoint. Checksums detect
accidental changes. The journal still depends on a trusted host, a
persistent filesystem with working exclusive creation and fsync, and
protection against deletion or rollback. The lock is local to one
installation. Retain the entire journal through incident review.
