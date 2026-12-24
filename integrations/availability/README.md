# Regional availability and recovery

Deploy one independent [Harbor HA installation](https://goharbor.io/docs/2.16.0/install-config/harbor-ha-helm/)
per region. Keep a **single writable origin per project** and replicate its
immutable releases to one or more standby sites. A standby accepts writes
from the replication account only. Route clients to a regional DNS name.
The [guarded switchover](#guarded-switchover) can change which installation
accepts writes. Cluster deployment, traffic isolation and routing remain
operator actions.

This directory targets [Harbor Helm 1.20.0](https://github.com/goharbor/harbor-helm/tree/v1.20.0)
and Harbor 2.16.0. Run the examples from `integrations/availability` with
Python 3.11+, Helm 3 or 4, Bash, curl and sha256sum. The tests also use
PyYAML. `./test.sh` verifies the official package checksum, renders it
locally and exercises the API logic with mock responses. For offline use,
set `HARBOR_CHART_TGZ` to an existing archive. The checksum still applies.

## Prepare each site

- Provide a separate cluster or isolated namespace, three schedulable
  zones with `topology.kubernetes.io/zone` and `kubernetes.io/hostname`
  labels, and capacity for rollouts and an unavailable zone. The overlay
  sets three replicas per deployment, a minimum of two available during
  voluntary disruptions and a maximum spread skew of one. Validate the
  spread on actual nodes. Budgets cannot prevent outages or control
  Deployment updates.
- Use an HA PostgreSQL writer endpoint on port 5432, a dedicated
  `registry` database and `harbor` owner with schema migration rights.
  Trust the server CA and match its DNS name. SSL mode is `verify-full`.
  Size connections for Core and Exporter, up to 40 per Pod plus surge,
  maintenance and emergency headroom.
- Provide a dedicated HA Redis primary endpoint on TLS port 6379
  with logical databases 0, 1 and 2, persistence, no eviction and a
  stable address through failover. This configuration uses the default
  user. A sharded Redis Cluster cannot provide these logical databases.
- Use a private, versioned, encrypted regional S3 bucket dedicated to
  this installation. Grant bucket listing and required object and
  multipart operations scoped to the bucket. Redirects are disabled,
  so registry Pods carry blob traffic. Never attach two independent
  Harbor databases to the same writable bucket.
- Provision a redundant ingress class that routes to HTTPS backends,
  validates their certificates and supports long uploads, large bodies
  and the original Host and protocol headers. Check the controller's
  settings for the chart's Ingress annotations. Keep metrics internal.
  Require restricted network access to backing services.
- Register and test an independent HA scanner in **each** site before
  admitting production images. The chart's single integrated Trivy
  installation is disabled. Configure scan-on-push, signing and admission
  requirements, retention, quotas, identity providers, project permissions
  and robot accounts independently in both regions.

Provision the following Secrets through your existing secrets manager in
each site's namespace. Use independent values per site and keep recoverable
copies of signing and encryption material outside the cluster.

| Secret | Required keys or contents |
| --- | --- |
| `ha-ghcr` | Kubernetes Docker registry pull credential with read access to the three GHCR packages |
| `ha-edge-tls` | `tls.crt` and `tls.key` for the site hostname |
| `ha-{core,portal,jobservice,registry}-tls` | Four Secrets, each with `tls.crt`, `tls.key`, `ca.crt`. Include the rendered Service names in certificate SANs, e.g. `harbor-core`, plus localhost and 127.0.0.1 on Core. Use a common internal CA. |
| `ha-ca` | `ca.crt` trust bundle for external services |
| `ha-signing` | Matching RSA `tls.key` and `tls.crt` for registry tokens |
| `ha-admin` | Bootstrap `HARBOR_ADMIN_PASSWORD` |
| `ha-encryption`, `ha-core`, `ha-xsrf` | Respectively `secretKey` (16 characters), `secret` (16), `CSRF_KEY` (32) |
| `ha-jobs`, `ha-http` | `JOBSERVICE_SECRET` and `REGISTRY_HTTP_SECRET` respectively |
| `ha-registry-auth` | `REGISTRY_PASSWD` and matching bcrypt `REGISTRY_HTPASSWD` line for `harbor_registry_user` |
| `ha-postgres` | `password` |
| `ha-redis` | Raw `password` and three authenticated TLS URLs as described below |
| `ha-s3` | Only `REGISTRY_STORAGE_S3_ACCESSKEY` and `REGISTRY_STORAGE_S3_SECRETKEY` |

Build `ha-redis` URLs in the secret manager from the same URL-encoded
password and hostname as the Redis endpoint. Use the form
`rediss://:<encoded-password>@<host>:6379/<index>`. Set `core-url` to
database 0, `jobs-url` to 1 and `registry-url` to 2. Append
`?idle_timeout_seconds=30` to the Core and registry URLs. Explicit Pod
environment variables take precedence over unauthenticated chart defaults.
Keep `redis.external.existingSecret` unset. The
[1.20.0 helper](https://github.com/goharbor/harbor-helm/blob/v1.20.0/templates/_helpers.tpl)
uses Helm lookup and can inline credentials in ConfigMaps on a connected
render. Restart affected workloads after rotating environment references.

## Render and deploy

Copy `site.example.json` for each region. Set its six nonsecret fields.
Review the actual published release and save a JSON object of six image
index digests outside this directory. Each value is `sha256:` plus 64
lowercase hexadecimal characters. Use the three verified release indexes
and the three matching upstream indexes.

| Digest key | Repository | Tag |
| --- | --- | --- |
| `core`, `portal`, `jobservice` | `ghcr.io/coderpunch/harbor-<key>` | Same `v2.16.0-cp.N` build including any attempt suffix |
| `registry` | `docker.io/goharbor/registry-photon` | `v2.16.0` |
| `registryctl` | `docker.io/goharbor/harbor-registryctl` | `v2.16.0` |
| `exporter` | `docker.io/goharbor/harbor-exporter` | `v2.16.0` |

For example, verify the signed `release.json` and per-image evidence using
the repository's trusted publication key. Next, combine that manifest with
a separately reviewed `official.json` containing only the three upstream
digest keys. This example uses jq. The values generator checks digest
format, so verify the signatures before using the file.

```sh
set -eu
RELEASE=$(jq -er 'select(.upstream == "v2.16.0") | .tag' release.json)
DIGESTS=$(mktemp)
jq -e --slurpfile upstream official.json '
  .images as $images |
  reduce ["core","portal","jobservice"][] as $key ($upstream[0];
    if $images[$key].image == ("ghcr.io/coderpunch/harbor-" + $key)
    then .[$key] = $images[$key].digest else error("unexpected image") end)
' release.json > "$DIGESTS"
```

Set `RELEASE`, `SITE`, `DIGESTS` and `CONTEXT` to the reviewed release,
site file, image lock and explicit cluster context. Use a private working
directory for rendered files.

```sh
set -eu
work=$(mktemp -d)
./chart.sh "$work/harbor.tgz"
./values.py --site "$SITE" --release "$RELEASE" --digests "$DIGESTS" > "$work/values.json"
helm template harbor "$work/harbor.tgz" --namespace harbor \
  -f "$work/values.json" > "$work/manifests.yaml"
```

For inspection only, replace `--digests "$DIGESTS"` with
`--preview-unpinned`. Review the pinned manifests, test against a
disposable site and complete the backup checks below before installing or
upgrading a single region.

```sh
helm upgrade --install harbor "$work/harbor.tgz" --kube-context "$CONTEXT" \
  --namespace harbor -f "$work/values.json" --wait --timeout 20m
kubectl --context "$CONTEXT" -n harbor get pods -o wide
kubectl --context "$CONTEXT" -n harbor get pdb
```

## Set up one-way replication

On the source, register a [Harbor replication endpoint](https://goharbor.io/docs/2.16.0/administration/configuring-replication/)
for each standby. Use the standby's HTTPS DNS name on port 443, verify
its certificate and test the connection. Precreate matching private
projects. Give the endpoint a dedicated destination robot with pull and
push access only to the required projects. Configure tag immutability.

The CLI uses the [Harbor v2 API](https://github.com/goharbor/harbor/blob/v2.16.0/api/v2.0/swagger.yaml)
with verified HTTPS, no redirects and no password argument. Set
`HARBOR_USER` and `HARBOR_PASSWORD_FILE` to a source system robot name
and a restricted, mounted credential file. Grant registry read and
replication policy list access for plans, replication execution list
access for freshness checks and policy create/update only for writes.
Use trusted site DNS names. The API client sends credentials to the
specified source. Repeat once per project and remote endpoint ID.

```bash
pair=(--source harbor-east.example.org --target harbor-west.example.org \
      --registry-id 7 --project platform --minutes 15)
./replicate.py "${pair[@]}"                 # GET only
```

After reviewing that plan, pass `--apply` explicitly to write and read
back the policy. Check freshness separately after the first transfer.

```bash
./replicate.py "${pair[@]}" --apply
```

```bash
./replicate.py "${pair[@]}" --check 30      # GET only
```

The policy schedules one active transfer at a time, keeps repository
paths and excludes deletion and overwrites. Reuse the same project,
registry ID and target on subsequent runs. The tool refuses an unmanaged
name collision or an insecure or mismatched endpoint. Serialize policy
edits and review other rules for overlap. An update reschedules the rule.
Use `--pause` for a preview, then `--pause --apply` to stop scheduling at
the current interval. Wait separately for in-flight transfers. Reapply
without `--pause` to resume.

Check execution failures and alert on a nonzero `--check` result.
The age limit uses the last successful execution's **start** time.
A 15-minute cadence does not guarantee a 15-minute recovery point.
Queue delays, active transfers, conflicting tags and outages can extend
lag indefinitely. Set a recovery point objective (RPO) and recovery time
objective (RTO) per project. A recent success can include no relevant artifacts.

Maintain an independent trusted JSON inventory of required immutable
releases keyed by `project/repository:tag` with the expected SHA-256
manifest or multi-platform index digest as each value. Use separate
read-only credentials for each site's health and artifact checks.

```sh
./verify.py --site harbor-west.example.org --inventory "$INVENTORY"
```

Run against each region. The command exits nonzero on unhealthy status,
missing artifacts or digest mismatch. Also pull representative manifests,
platforms and blobs with real clients and independently verify signatures,
referrers, attestations, scan results and permissions. A metadata check
cannot prove blob availability.

## Guarded switchover

**Harbor's read-only control is installation-wide.** Use this procedure
only for two dedicated sites with the same projects and the same intended
writer. Both sites must be reachable and healthy. Never use it for split
project ownership, proxy caches or an unreachable former writer. There
is no forced promotion.

Run the deterministic offline drill before the first maintenance window.
It uses two in-memory sites and exercises the same checks as the CLI,
including a multi-platform index, an untagged child, multiple tags and
a deliberately corrupted blob. It uses no network or credentials.

```sh
python3 -B test_switchover.py --drill
```

A separate local integration rehearsal used two independent Harbor Core
2.16.0 processes, Redis, PostgreSQL and Distribution instances. It exercised
the real configuration API, a pushed OCI image, promotion, rollback and
authenticated upload denial. An extra tag on the promoted side blocked
rollback with both sites read-only. The loopback fixture adapted the
external hostname and omitted the health checks for its absent Portal,
Jobservice and registryctl. This leaves end-to-end ingress, load-balanced
replica convergence, live replication and object storage to a staging drill.
The production client has no override for site health or HTTPS.

### Prepare and compare

Run `switchover.py` on one controlled Linux host. Reserve exclusive change
control across BOTH sites including admin consoles and other automation.
The CLI locks the local script during writes. This lock cannot coordinate
different hosts or checkouts. Set `HARBOR_SOURCE_USER`,
`HARBOR_SOURCE_PASSWORD_FILE`, `HARBOR_TARGET_USER` and
`HARBOR_TARGET_PASSWORD_FILE` to separate short-lived site administrator
accounts and paths to protected files. Use trusted per-site DNS names on
HTTPS port 443 that match Harbor's configured external URLs. Preserve the
source and target order through rollback.

```bash
sites=(--source harbor-east.example.org --target harbor-west.example.org)
./switchover.py verify "${sites[@]}"
```

This preliminary check uses GET requests only. It compares every project,
repository, artifact digest and tag reported by the Harbor administrator
API, including untagged artifacts. It validates page counts, reads each
manifest by digest and tag through the registry, checks child and subject
references and hashes each referenced config and layer on both sites. It
reads the inventories again to reject drift. Account for the bandwidth,
egress charges and duration of multiple full reads. Pulls can update
access statistics. Keep registry redirects disabled. Unsupported schemas,
unavailable content, token expiry and manifests over 16 MiB block the
transition. Reconcile mismatches before proceeding. No automatic deletion
or overwriting takes place.

### Fence and promote

1. Quiesce client writes at every ingress, including alternative routes.
   Drain uploads and background mutations. Complete final replication,
   then pause **all** policies on both sites and wait for active executions
   to finish. Stop scheduled retention, garbage collection and external
   writers. Keep the administrative and pull paths reachable. Take recovery
   checkpoints. Maintain isolation until the procedure is complete.
2. Review the fence plan. Output `read_only` is ordered source then target.
   Applying the exact plan authorizes the global outage for writes.

```bash
./switchover.py fence "${sites[@]}"
# After review, supply the printed approval manually.
./switchover.py fence "${sites[@]}" --apply "$FENCE_APPROVAL"
```

3. Check for `[true, true]`. The tool writes only `read_only` through
   `PUT /api/v2.0/configurations` and verifies the setting. It submits
   invalid project names and requires Harbor's specific read-only 403
   on independent connections. Confirm all Core replicas have converged
   through your own load balancer controls. Repeated requests alone cannot
   establish that every replica was sampled.
4. With both sites fenced, review and approve a fresh promotion plan.

```bash
./switchover.py promote "${sites[@]}"
# Only after verifying the target, inventory and isolation.
./switchover.py promote "${sites[@]}" --apply "$PROMOTION_APPROVAL"
```

5. Expect `[true, false]`. Apply repeats the full parity check and rejects
   changed plans. It verifies both fences, opens only the target and checks
   the old writer remains fenced. The approval is a deterministic plan
   fingerprint. It offers no authentication or distributed locking.
   Review it anew for every transition. Verify routing, TLS, token issuance,
   permissions and real pulls before restoring client traffic.

### Failure and rollback

Any nonzero exit means keep traffic isolated. Inspect both sites before
retrying. If an attempt to open the new writer returns an ambiguous result,
the tool attempts to fence it again. Network loss, interrupted processes
and concurrent administrators can leave the outcome uncertain. No API
sequence provides an atomic two-region transaction.

To return writes to the original source, first copy any new releases back
under a separate controlled recovery procedure. A read-only Harbor also
rejects replication pushes, so keep clients fenced externally while
allowing narrowly scoped repair access. After draining, re-run the
`fence` preview and apply above. Rollback requires both fences and the
same complete parity checks as promotion.

```bash
./switchover.py rollback "${sites[@]}"
# Review the rollback plan separately.
./switchover.py rollback "${sites[@]}" --apply "$ROLLBACK_APPROVAL"
```

Expect `[false, true]`. Verify the original site before restoring its
traffic. Leave automatic replication disabled until the passive site is
externally restricted to the replication writer. Harbor's global read-only
flag must be cleared there by the administrator before accepting mirrored
pushes. Metadata verification cannot establish parity of users, policies,
permissions, external package backends, orphaned storage objects or traffic
routing. Check those independently.

## Maintenance, failover and recovery

1. Record the image lock, chart, configuration and credential versions.
   Take encrypted PostgreSQL backups with point-in-time recovery and
   independent versioned bucket backups. Preserve Redis persistence,
   deployment configuration, signing and encryption keys, trust roots and
   access policies. Quiesce writes, garbage collection and retention for
   a consistent recovery checkpoint. Keep copies outside the region and
   regularly rehearse a complete restore on an isolated network.
2. For maintenance, confirm standby health, inventory and tested pulls.
   Drain one node at a time, wait for readiness and check zone placement.
   For upgrades, review upstream migrations, test a restored copy and
   pause replication during incompatible versions. Upgrade the standby
   first, validate its database and services, then upgrade the source.
   Restore matching old data and images if schema rollback is unsafe.
   Recheck the chart checksum, application version, secret handling and
   API contracts before changing the supported upstream release.
3. During a regional outage, use your independent infrastructure controls
   to fence the old writer including robots and automation. The guarded CLI
   refuses a transition while either site is unreachable. Pause outbound
   replication where possible. Verify the standby independently, identify
   any missing releases and obtain an
   explicit decision on data loss. Keep writes closed until fencing and
   the recovery point are confirmed. Reconfigure clients or routing,
   DNS, TLS names and token issuer URLs together. Test login, pull,
   authorization and a controlled push before allowing normal writes.
4. Restore the failed site in isolation with consistent database and
   object versions. Review queued jobs before bringing workers online.
   Reconcile missing artifacts from the current writer, verify digests
   and resolve tag conflicts explicitly. Never run reciprocal schedules.
   Fence the active writer before switching back, then resume exactly
   one replication direction. Measure actual recovery time and data loss
   in drills, including DNS caching, token refresh and backlog drain.
