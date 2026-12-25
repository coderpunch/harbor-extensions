# Coordinate capture and test a restore

Use [capture.py](capture.py) on one designated maintenance host to take a
repeatable encrypted checkpoint of a **writable Harbor origin**. It closes
Harbor writes, captures the PostgreSQL database, registry files and selected
configuration, checks the staged archive and publishes its digest. The
operator chooses whether to reopen writes after a successful checkpoint.
A separate [verify_capture.py](verify_capture.py) job can restore each
day's newest checkpoint into a disposable PostgreSQL instance without
connecting to the source. Both commands preview by default.

## Decide whether this fits your site

- Allow a write outage for the full copy, database dump, verification and
  encryption. Use the directly mounted POSIX Distribution v2 tree, or
  [export a versioned S3 prefix](s3_export.md) automatically. The image
  inventory must contain at least one SHA-256 OCI or Docker v2 image.
  Index children, subjects, configurations and layers must be stored in
  the same repository as their references. Foreign layers, in-progress
  uploads, missing links or unsupported manifest layouts can stop the run.
- Use an origin that only accepts registry writes through Harbor's
  read-only guard. Restrict other administrators, maintenance controllers,
  direct registry writes, bucket mutations, database administration,
  automatic cache fills and schema changes for this interval. Arrange a
  separate interval for replication, retention, garbage collection and
  other background jobs. Keep all replication policies disabled and
  drain job queues. Any pending, scheduled or running row in Harbor's
  execution or task tables blocks this conservative profile. The job
  does not edit schedules, stop services or change cloud permissions.
- Run all cutovers and backups from the same trusted installation. Its
  local lock cannot stop a second installation. The API probes check the
  configured hostname. Validate the read-only behavior of every Core
  replica separately before enabling scheduled jobs. If you cannot
  exclude other writers, use [a separately isolated snapshot](backup.md)
  and leave automatic capture disabled.
- Use a dedicated unprivileged Linux account, Python 3.10+, GnuPG,
  PostgreSQL client tools matching the server and a direct primary
  connection. Back up the Harbor database in its standard public schema.
  The dedicated libpq service must read all data including sequences
  and acquire [PostgreSQL SHARE locks](https://www.postgresql.org/docs/16/sql-lock.html)
  on all public tables. These locks exclude conflicting writes while
  permitting the dump to read. A read-only backup role lacks the required
  privileges. The role needs SELECT and at least one of UPDATE, DELETE
  or TRUNCATE on each table, or ownership. Treat its credentials as
  write-capable and restrict access accordingly. Avoid superuser credentials.
  Use a direct connection without a transaction pooler, failover routing
  or read replicas.
- Configure retention, immutable off-site copies and authenticated
  transport of backup records separately. Keep point-in-time database
  recovery, object versioning, Redis, other package stores and disaster
  recovery plans. These jobs do not provide continuous protection.

## Prepare and approve the capture

1. Start with [capture.example.json](capture.example.json). Follow
   [the preparation guide](backup.md#prepare-the-capture-host) for the
   trusted encryption certificate, libpq service, TLS and credentials.
   Pin the direct origin DNS name and its verified Helm revision. The
   configured revision is an operator assertion. Review it on every
   Helm change. Keep the private decryption key off the capture host.
2. Point `registry` at the live directory containing `repositories/` and
   `blobs/sha256/`. For S3, set `registry` to an empty, private,
   encrypted staging directory and supply the additional
   [s3 configuration](s3_export.md). Add space for a full S3 download.
3. Point `configuration` at the actual, nonempty configuration directory.
   Include chart values, recovery instructions, image and chart locks,
   certificates and credentials needed to rebuild this site. To collect
   files from other paths at capture time, map additional archive
   filenames to their approved absolute paths in `coordination.extraFiles`.
   Names are relative to the root of the archived configuration. Use
   an empty object when all files are already present. The job copies
   these files to private scratch. It never alters the source directory.
   Use ordinary files and directories without symlinks. Keep parent
   directories, paths and mounts under trusted administrative control.
4. Create disjoint `scratch`, `output` and `coordination.state` directories
   owned by the backup user, mode 0700. Use filesystems supporting hard
   links for output and records. Allow room for the plaintext tar, dump
   and staged configuration in encrypted scratch, plus the encrypted
   archive in output. Protect the records independently of the ciphertext.
5. Choose a quiet period of 6 to 600 seconds. Allow for inflight requests,
   cache expiry and convergence across replicas. Set `resumeWrites` to
   `true` only if this host has exclusive authority to restore this
   origin as the writer. The example leaves the origin read-only even
   on success. Repeated automatic runs require a writable origin.

From `integrations/availability`, preview the policy on the intended host.
The preview reads Harbor, PostgreSQL, files and optional S3 metadata.
It makes no changes to Harbor or the database.

```bash
export HARBOR_USER=admin
export HARBOR_PASSWORD_FILE=/run/credentials/harbor.password
python3 -B capture.py --config /etc/harbor/capture.json
```

Review the origin, revision, configuration, directories, storage mode,
encryption recipient and reopening policy. Supply the returned approval
only when the maintenance interval is authorized.

```bash
python3 -B capture.py --config /etc/harbor/capture.json --apply "$APPROVAL"
```

This is a **reusable approval** for the specified settings and host. It
binds the configuration file values, recipient and service file contents,
configuration tree and extra file checksums, and directory identities.
It permits changes to the regular repository inventory between runs.
Changes to the pinned inputs require a fresh review. Protect the approval
and logs alongside the settings. Possession of the approval does not
authenticate the caller.

### What happens during capture

1. Check admin access, direct endpoint identity, health, replication,
   task status, database permissions, writability, supported storage
   and the absence of unresolved attempts. Reject an existing standby.
2. Persist a pending record. Enable Harbor read-only mode, check three
   independent write denials and record the PostgreSQL version of the
   read-only setting. Wait the configured interval and recheck state.
3. Collect the approved files and storage contents. Verify revision
   links, per-repository layer and configuration links, manifest digests,
   referenced sizes and tag links where present. PostgreSQL holds the
   authoritative tag names. Recheck the inventory and file metadata.
4. Acquire the table locks without waiting for a conflicting writer.
   Read the dump and assemble the tar while holding the locks. Confirm
   the same database transaction still holds all locks before releasing
   them. Read the assembled tar back, including all file checksums.
   Encrypt it, recheck the source and verify the ciphertext by reading
   it back. The job refuses a changed fence, storage listing or source
   inventory. Keep the service timeout within four hours for this profile.
5. Publish the encrypted file and a separate mode 0600 `<sha256>.json`
   record. Check the fence and resume only if approved. Clear the
   pending marker after success. The archive contains a **read-only**
   configuration even when the source resumes. Decryption and full
   restoration checks occur separately on the recovery host.

Treat a failed job, a timeout or a `*.pending.json` record as a maintenance
incident. After starting the fence, the tool attempts to keep writes
closed on any failure, including an ambiguous reopen. A killed process or
lost connection can leave the actual state uncertain. Isolate writes and
inspect every replica, the database, registry and archive publication
before acting. A complete archive and digest record can exist after a
failed reopen. Keep recovery inputs separate from partial output. Inspect
scratch for plaintext. Resolve the original failure, preserve the pending
record outside the state directory and independently confirm the intended
writer before resuming service. There is no automatic takeover of an
interrupted operation.

## Automatically test a restore on a separate host

Use an isolated Linux host with matching PostgreSQL server and client
tools in PATH, GnuPG, a dedicated user and no production network access.
This profile creates a new UTF-8 database with C locale and standard
extensions. Use [manual isolated recovery](backup.md#verify-and-restore-in-isolation)
if the source requires another locale or extra extensions. **Only restore
trusted database dumps.** The restoring role can execute SQL. This
procedure is intended for a dedicated disposable system.

- Copy [verify_capture.example.json](recovery/verify_capture.example.json)
  to the recovery host. Pin the expected source and revision. Choose
  `maxAgeHours` from 1 to 168. Provide a private GnuPG keyring with
  noninteractive access to the recovery key. Precreate separate private
  directories owned by the recovery user, mode 0700. Use a short absolute
  encrypted scratch path, at most 65 ASCII characters, with space for
  encrypted and plaintext copies, restored files and a new database.
- Deliver ciphertext to `archives` under its original filename. Separately
  deliver authenticated `<sha256>.json` records to `records` through a
  trusted channel. Dedicate the directory to this one source. Deliver
  complete records atomically, only after successful captures. Never
  derive trusted records from files supplied by the ciphertext store.
- Run the preview to see the selected metadata. It refuses ambiguity,
  stale input, a different current revision or an absent newest archive.
  It never falls back to an older record. Supply `--apply` to perform
  the actual integrity and restoration test.

```bash
python3 -B verify_capture.py --config /etc/harbor/verify_capture.json
python3 -B verify_capture.py --config /etc/harbor/verify_capture.json --apply
```

The drill starts a new PostgreSQL server inside private scratch using a
local Unix socket with TCP disabled. A fresh non-superuser role restores
the archive. The drill checks the ciphertext, decrypted manifest, dump,
database counts, referenced blobs, restored file hashes, read-only state
and repository links. It stops PostgreSQL and removes the disposable
tree before publishing a [restore receipt](backup.md#verify-and-restore-in-isolation)
in `receipts`. This default drill and `backup.py restore` both produce
`coderpunch.harbor/restore-v1`. These data checks alone cannot authorize
an upgrade. Inspect leftover scratch before retrying after interruption.

## Prove private access before an upgrade

Before capture, create a small, single-platform OCI image with at least
one layer in a hosted, explicitly private project. Keep its tagged digest
and a dedicated pull-only robot account valid through the rehearsal.
Include the matching Core encryption key and token signing key as `key`
and `private_key.pem` in the archived configuration, as shown in
[the capture example](capture.example.json). Use the source release's
trusted Core executable and SQL migrations. Verify both against the
approved distribution independently of the archive.

Prepare the isolated recovery directories and trusted capture record as
above. Use a disposable Linux network namespace with **only loopback**
and no access to live services. The optional probe starts PostgreSQL,
Redis, Distribution and Core over loopback. The socket-only systemd
verification example runs the data checks only. Use a separate
unprivileged rehearsal account or job with the complete `integrations`
tree, compatible PostgreSQL binaries, GnuPG, OpenSSL, `redis-server` and
`docker-registry` in PATH. Install Python packages `bcrypt`, `cryptography`,
`PyJWT` and `requests`. Keep temporary files on private encrypted storage.

Save a protected probe file such as `/etc/harbor/private-image.json`.
Replace the example values with the approved repository, tag, full
manifest digest, Core binary SHA-256 and robot name. Put only the robot
secret in a separate regular file owned by the rehearsal user, mode 0400
or 0600. All paths must be absolute.

```json
{
  "core": "/opt/harbor/harbor_core",
  "coreSHA256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "migrations": "/opt/harbor/migrations",
  "repository": "private/restore-check",
  "tag": "known",
  "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "user": "robot$private+restore",
  "passwordFile": "/run/credentials/restore-reader"
}
```

```bash
args=(--config /etc/harbor/verify_capture.json --probe /etc/harbor/private-image.json)
python3 -I -B verify_capture.py "${args[@]}"
# After reviewing the preview
python3 -I -B verify_capture.py "${args[@]}" --apply
```

Review the preview's selected source, revision and archive digest before
applying. The probe repeats the restore and checks the repository links
against the recovered inventory. It boots a fresh Core with the archived
keys, recovered database, new Redis and a local filesystem copy of the
registry. Anonymous manifest and layer reads must return 401. The robot
must obtain a signed grant limited to pulling the selected repository,
retrieve the exact manifest by tag and digest, and fetch the matching
configuration and every layer. The database must stay fenced with the
same inventory. Portal, Jobservice and registry controller health are
simulated. Rehearse a full deployment and external dependencies separately.

Only a successful probe publishes a `readiness-*.json` file with schema
`coderpunch.harbor/upgrade-readiness-v1`. Pass **that file** and the same
ciphertext to the [upgrade tool](../upgrades/README.md) within 24 hours
of capture. Keep both files private. Transport the receipt independently
through an authenticated channel. Its checksum binds the results to the
source, revision, timestamps and archive digest to catch mixed records.
It has no independent signature. A failed probe requires investigation
and a fresh successful rehearsal.

## Schedule and test

Install [the capture service](systemd/harbor-capture.service) and
[its timer](systemd/harbor-capture.timer) on the trusted maintenance host.
Set `HARBOR_CAPTURE_APPROVAL=<reviewed digest>` in a protected
`/etc/harbor/capture.env`. Adjust the mounts, user, source credentials,
Python environment and paths. For S3 also add the staging directory
to `ReadWritePaths`. Avoid running the existing manual snapshot timer
in the same interval. Install [the verification service](systemd/harbor-verify-capture.service)
and [its timer](systemd/harbor-verify-capture.timer) on the recovery
host only. The examples use 02:00 UTC and 07:00 UTC respectively.
Allow for capture time and independent transfer. Test each service
manually on a disposable environment before scheduling. Monitor job
exit status, pending markers, archive age and receipt freshness.

Run `python3 -B test_capture.py` for isolated policy and failure checks.
The [live regression](test_capture_live.py) uses disposable Harbor,
PostgreSQL, Redis, Distribution and GnuPG on loopback. It verifies a
write freeze and reopening, detects damaged staging, destroys the
source and proves a private pull from the restored checkpoint.
