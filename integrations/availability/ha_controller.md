# Kubernetes recovery with external PostgreSQL, Redis and S3

[ha_controller.py](ha_controller.py) is an opt-in producer for the
[regional recovery protocol](region-loss.md). It compares a complete
**cold** database and registry checkpoint on two independent installations
of the [HA chart](README.md). It observes existing provider controls.
It never changes a database, scales a deployment, sets a bucket policy,
empties Redis or grants itself authority. The existing watcher is the only
part of this procedure that changes DNS or opens the target Harbor writer.

This profile requires downtime and access to **both** control planes and
all six backends throughout recovery. It covers loss of the source Harbor
workload. If a source backend, cluster API or authority is lost, keep
both sites isolated and use separately authorized [cold restore](backup.md).
A replication schedule, follower lag of zero or an old backup cannot
substitute for the final checkpoint.

## Scope and trust

Use two isolated, single-tenant namespaces and accounts, one independent
controller per site, a separate watcher and the two pinned [HTTPS
publishers](evidence_server.md). Only the controller of a given site
gets its observation credentials. Keep the source unable to reach the
target backends even with its old application credentials. Independently
restrict administrators, emergency access, jobs, direct storage paths,
alternate Kubernetes contexts and node-local workloads. Suspend GitOps,
autoscaling and other reconcilers. A resource quota cannot stop an
orphaned Pod on a partitioned node. The durable service-side blocks
below must hold across restarts and partitions. Rehearse them with the
provider before accepting this profile.

Use Harbor 2.16.0, chart 1.20.0, five Deployments with three replicas
each, a dedicated PostgreSQL 16 primary, dedicated standalone Redis and
a versioned AWS S3 bucket per site. Require the same application schema,
images, settings, user identity sources, registry encryption and approved
feature policies at both sites. Reject proxy projects, unreviewed extras,
alternate storage, Redis clustering, shared backends and asynchronous
failover to unmanaged replicas. Externally managed credentials, scanners,
identity providers and KMS keys need their own continuity checks.

### Establish a cold barrier

Prepare an independent [one-use plan](region-loss.md#prepare-a-one-use-plan)
with both sites healthy and the intended inventory already matched. The
original review expires within 24 hours. Keep client writes and job
submissions isolated at every path. Drain queued and running transfers,
replication, retention, garbage collection and other jobs. Enable and
verify Harbor read-only mode at both sites. Reconcile any pending
configuration and grant changes before the final copy.

The infrastructure operators must establish the following state on the
source and on the restored target before their respective measurements.

* Stop the five Deployments with desired and actual replicas at zero.
  Use an enforced, unscoped ResourceQuota named `harbor-recovery-stop`
  with only `pods: "0"` under `spec.hard`. Wait for quota status and
  zero remaining Pods. Keep all non-Harbor writers blocked.
* Disable login for the PostgreSQL application role `harbor` and drain
  existing sessions. Only the trusted controller `dr` may log in. The
  probe rejects prepared transactions, subscriptions, competing sessions,
  dirty or unsupported migrations, background work recorded as active,
  extra extensions and a disabled fsync. Require synchronous commits
  across the source history. The controller needs complete catalog,
  control-system and data visibility and unrestricted read access to
  every table, sequence and large object for pg_dump. Prevent other
  principals from assuming its identity. Use the same pg_dump version,
  database encoding, collation and settings on both sides.
* Only an empty, drained Redis instance is supported. Revoke old sessions
  and confirm no queue or authoritative state would be lost. Do not flush
  a live instance to satisfy a check. Persist the ACL in
  `/etc/redis/harbor.acl`. Require exactly two lines, `user default off`
  and `user dr on` followed by a strong password hash beginning with
  `#` and restricted observation permissions. The controller uses
  INFO, ACL WHOAMI, ACL USERS, ACL GETUSER, CONFIG GET and CLIENT LIST.
  Disconnect all other clients and deny all alternative credentials.
  The local `redis-acl` input must be a trusted live read-only projection
  of that actual file. An earlier exported copy is unsafe. The probe
  checks the live users, password requirements, configured ACL path,
  client list, run ID and keyspace independently.
* Disable S3 lifecycle mutations and all replication into the bucket.
  Finish or abort multipart uploads and confirm versioning is enabled.
  Require an unconditional object write denial for every principal.
  The policy check expects the following statement, with the actual
  bucket name substituted. Have the bucket owner review and administer
  it. This blocks all object changes, including ordinary recovery writes,
  until removed. Keep policy management and service-level bypasses under
  independent control.

```json
{
  "Effect": "Deny",
  "Principal": "*",
  "Resource": "arn:aws:s3:::example-harbor-east/*",
  "NotAction": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectAttributes", "s3:GetObjectVersionAttributes"]
}
```

Verify actual denials with the former workload credentials, including
after a restart. Preserve these controls on the original source even after
successful promotion. The probes cannot detect every provider backdoor,
privileged operator or out-of-band change between observations.

## Controller preparation

Use trusted Linux hosts with Python 3.11+, PyYAML, boto3, redis-py,
kubectl and current PostgreSQL 16 tools in `/usr/bin`. Use a dedicated
non-root account, protected executables and private encrypted storage.
All controller files contain sensitive metadata, including fingerprints
of credentials. Use absolute canonical paths, private 0700 directories
and single-link 0600 or 0400 files owned by the service account. Keep
records separate from writable publisher spools. Reserve space in the
access directory for a temporary full plain-text database dump.

In the site's private access directory supply `kubeconfig` containing a
trusted, explicit context with verified cluster TLS and no execution
plugins. Grant read access to the namespace, quota, Pods, Deployments,
ConfigMaps and mounted Secrets. Provide `pgpass` for `dr` on database
`registry` at port 5432, `ca.pem` for both PostgreSQL and Redis,
`redis-password` for `dr` at port 6379 and the live `redis-acl`
projection. Use independent read-only AWS credentials for the local
bucket. In addition to the [S3 export](s3_export.md) permissions the
controller checks bucket policy and lifecycle configuration.

1. Copy [ha-topology.example.json](ha-topology.example.json) onto both
   controllers. Set both contexts, namespace UIDs, release names,
   hostnames, expected bucket owners and inventory bounds. The only
   supported prefix is `docker/registry/v2/`. Use the same topology
   bytes on both sides. Compute the canonical topology digest below.
2. Run `inspect --side source` and `inspect --side target` on the
   respective hosts. Use the example placeholder binding digests for
   initial inspection. Compare each installation against the reviewed
   Helm render, Secret references, service identities and actual network
   routing. Manually compare image digests, feature flags, environment
   variables and Secret projections across both sites. These templates
   are pinned independently, so approval must establish parity. Verify
   that no environment override or proxy bypasses the named backends.
   Keep exactly the two documented access keys in `ha-s3`. The check validates the rendered PostgreSQL, Redis and
   registry settings and binds Deployment UIDs and Pod templates,
   ConfigMaps and mounted native Secret payloads. Preserve the Harbor
   encryption key in `ha-encryption` on both sides of this recovery pair.
   This exception to independent provisioning protects access to stored
   data. Preserve matching feature Secrets mounted
   on `cp-*` volumes. Use distinct signing, service and backend credentials.
3. Enter both independently verified binding digests in the topology,
   recalculate its digest and authorize that exact result separately at
   both controllers. Deliver the reviewed plan and its approval through
   independent channels. Repeat the review after any change.

```bash
set -euo pipefail
umask 077
topology=/etc/harbor/recovery/topology.json
python3 -I -B - "$topology" <<'PY'
import hashlib, json, sys
with open(sys.argv[1]) as stream:
    data = json.load(stream)
print(hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"),
                                allow_nan=False).encode()).hexdigest())
PY
```

Configure `TOPOLOGY_APPROVAL` and `RECOVERY_APPROVAL` from your review
and set up this command array on each controller.

```bash
controller=(python3 -I -B ha_controller.py --topology "$topology"
            --binding "$TOPOLOGY_APPROVAL" --plan /etc/harbor/recovery/reviewed.json
            --apply "$RECOVERY_APPROVAL" --access /etc/harbor/recovery/access)
"${controller[@]}" inspect --side source
```

## Verify and publish

On the source, once the cold barrier is in place, create the fence record
at a fresh path. Preserve the printed digest independently.

```bash
"${controller[@]}" seal --record /srv/harbor-dr/fence.json
```

The cut binds the reviewed direction, final WAL flush position, complete
plain PostgreSQL export, effective grants, shared identity material,
empty Redis state and current S3 objects. Only pg_dump's randomized psql
restriction delimiter is excluded. Each pinned object version is fetched
and hashed. The probe checks Distribution blob paths, repository links,
version history and the current listing. It refuses active uploads and
changes during measurement.

Copy and restore the **final** database into the independent target
cluster and copy every current registry object and link into its own
bucket under controlled isolation. Use an authenticated encrypted
transfer. Preserve ownership, roles and grants. Use a clean target Redis.
Re-establish the cold barrier after the copy. The controllers validate
the copy and do not perform the restore. Comparison is intentionally
strict. A differing dump order or schema blocks activation even if two
databases appear semantically equivalent.

Transfer the fence record privately. On the target, supply its independently
received digest as `FENCE_RECORD`. Keep the new target digest separately.

```bash
"${controller[@]}" replay --source-record /srv/harbor-dr/fence.json \
  --expected "$FENCE_RECORD" --record /srv/harbor-dr/replica.json
```

Only after replay passes, allow the replacement's own application
credentials, remove the target object's write block and the target quota,
and start the replacement with three replicas per Deployment. Keep the
external write barrier and native Harbor read-only mode in effect.
Do not restart Redis, recreate resources, change credentials or modify
the checkpoint after measurement. Confirm the correct database and
authorization boundaries independently. On each authority run the
matching command in a separate foreground service.

```bash
# Source
"${controller[@]}" publish --record /srv/harbor-dr/fence.json \
  --expected "$FENCE_RECORD" --spool /run/harbor-fence --watch

# Replacement
"${controller[@]}" publish --record /srv/harbor-dr/replica.json \
  --expected "$REPLICA_RECORD" --spool /run/harbor-replica --watch
```

The two authorities check the same historical cut. The source rehashes
its full checkpoint at publisher startup. Each refresh checks cluster
identity, replica state, database identity, permissions and WAL progress,
Redis process identity and S3 version inventory. A refresh over 25 seconds
fails closed. Schedule for the 30-second evidence lifetime, including
request latency. Large installations may exceed these limits. Use the
[watcher](region-loss.md#arm-the-watcher) only after both publishers are
healthy. A failed check withdraws evidence. Loss of an entire authority
prevents fresh observations. Never fabricate or refresh a record by hand.

After a switch, independently test private pulls, denials, account
access and a controlled write before allowing ordinary traffic. For
interruption, follow [the journal procedure](recovery-journal.md).
Do not reopen the old site. A reverse move needs fresh synchronization,
a separate approval and new records.

## Isolated validation

`python3 -B test_ha_controller.py` covers authority checks, Kubernetes
responses, quota failures, binding drift, lag and stale observations.
Run the optional trial on a disposable Linux system with private PostgreSQL
16 and Redis servers, redis-py, Moto with S3 support, boto3 and OpenSSL.

```bash
python3 -I -B test_ha_live.py --migrations /absolute/path/to/harbor/2.16/migrations
```

The trial applies the pinned Harbor schema to a disposable database,
changes a grant and blob after an older snapshot, rejects lagging copies,
restores and checks the final checkpoint with two pinned TLS witnesses.
It uses Unix sockets, two local databases and two Redis instances.
Kubernetes responses are fixtures and S3 is emulated. It does not measure
provider enforcement, isolated regional networks or full client recovery
time. Test two actual disposable clusters and independent provider
accounts before relying on this path.
