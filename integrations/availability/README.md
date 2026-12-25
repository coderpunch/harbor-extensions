# Regional availability and recovery

Deploy one independent [Harbor HA installation](https://goharbor.io/docs/2.16.0/install-config/harbor-ha-helm/)
per region. Keep a **single writable origin per project** and replicate its
immutable releases to one or more standby sites. A standby accepts writes
from the replication account only. Route clients to a regional DNS name.
Choose the [guarded switchover](#guarded-switchover) for manual routing
or [regional failover](#regional-failover-with-dns) to move the writer and
a signed DNS record together. For a lost primary, [pre-authorize recovery](region-loss.md)
only with independent durable fencing and replication evidence. Prepare [scheduled encrypted backups](#scheduled-encrypted-backups)
before a cut. Operators provide the infrastructure, isolate client writes
and approve the recovery point.

This directory targets [Harbor Helm 1.20.0](https://github.com/goharbor/harbor-helm/tree/v1.20.0)
and Harbor 2.16.0. Run the examples from `integrations/availability` with
Python 3.11+, Helm 3 or 4, Bash, curl and sha256sum. The tests also use
PyYAML and OpenSSL. `./test.sh` verifies the official package checksum, renders it
locally and exercises the API logic with mock responses. It also runs
[loopback drills](#regional-drills) when the local tools and unprivileged
account are available. For offline use, set `HARBOR_CHART_TGZ` to an
existing archive. The checksum still applies.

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

For an installation with opt-in extensions, follow the
[feature profile procedure](feature-profile.md) after preparing the six
digests. Use its paired chart and values in place of the baseline render
below. Keep the same profile for guarded updates.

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

For a cold checkpoint involving external PostgreSQL, Redis and S3,
use the [Kubernetes backend verification procedure](ha_controller.md).
It requires access to both control planes and the backend services.

**Harbor's read-only control is installation-wide.** Use this procedure
only for two dedicated sites with the same projects and the same intended
writer. Both sites must be reachable and healthy. Never use it for split
project ownership or an unreachable former writer. Proxy caches require
the separate [managed cache plan](proxy-promotion.md), matching private
bindings, warm content and local-only reads. That exception applies only
to planned switching and rollback. There is no forced promotion.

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

## Scheduled encrypted backups

For a running site, the [automated capture guide](capture.md) covers
preflight, approval, write coordination, encrypted capture and isolated
verification. Select local registry files or a [versioned S3 source](s3_export.md).
Use only one capture schedule for a site.

The [capture and recovery guide](backup.md) covers PostgreSQL, mounted
registry data, deployment configuration, key handling and an isolated
restore. Before using the [upgrade tool](../upgrades/README.md),
[prove private access](capture.md#prove-private-access-before-an-upgrade).
A data-only restore receipt cannot authorize an upgrade.
The [service](systemd/harbor-backup.service) and [timer](systemd/harbor-backup.timer)
opt into a daily capture at 02:00 UTC. No units run on checkout or install.

Prepare and test the capture manually first. Stage the reviewed source at
`/opt/harbor-extensions` and provide an unprivileged `harbor-backup` user
and group. Match [the example paths](backup.example.json) or edit the unit.
Keep the code and parent directories under trusted administration. Grant
the service account read access to the two frozen mounts, PostgreSQL
service and passfile, configuration and verified public key. Grant write
access only to private scratch and output directories. Use encrypted
storage. The system manager reads the root-only Harbor password at
`/etc/harbor/harbor.password` into a per-unit credential. Adjust
`HARBOR_USER` for the dedicated administrator account.

Choose the schedule to fit an existing quiesced maintenance window.
The timer never freezes a running site. Refresh both mounts, confirm the
Helm revision and isolate all writers before the job. Active replication
or missing read-only fences fail the job. Allow for the four-hour unit
timeout or adjust it for archive size. A missed schedule is skipped.
With a compatible systemd manager and credential support, install the
reviewed units explicitly on the capture host.

```bash
systemd-analyze verify systemd/harbor-backup.{service,timer}
sudo install -m 0644 systemd/harbor-backup.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now harbor-backup.timer
systemctl list-timers harbor-backup.timer
```

Monitor service failures and missing recent backups. Protect journal
access and forward the JSON record including the ciphertext digest to
independent authenticated storage. Replicate the encrypted archive
off-region and test recovery on a separate host. The timer neither
decrypts nor removes earlier captures. Stop future runs with
`sudo systemctl disable --now harbor-backup.timer`. Check whether a
running capture needs to finish before releasing the write fence.

## Regional failover with DNS

`failover.py` automates fencing, promotion, routing and failback between
two reachable, healthy installations. It supports an optional bounded
watch for public ingress failures. A network partition or loss of either
administrative endpoint stops the operation. There is no force mode.

1. Meet [the switchover requirements](#prepare-and-compare), including
   exclusive access, matching content and separate admin credentials.
   Isolate client writes externally and drain all background writers,
   including replication. Keep these controls in place during planning,
   watching and application. Verify independent recovery checkpoints.
2. Keep both direct site hostnames working independently of the client
   alias. Provision the **same alias** at both ingress controllers with
   different trusted leaf certificates valid for the alias. Preserve
   the Host header and route Harbor API, registry and token paths. The
   values generator provisions only direct hostnames. Test client login,
   push and pull over the alias on each side in staging before a cut.
3. Start with a CNAME from the alias to the source and a TTL between
   1 and 300 seconds. Wait out prior higher TTLs. Provide a dedicated
   HMAC-SHA256 TSIG key authorized for that one CNAME on one primary.
   For example, a BIND [update policy](https://bind9.readthedocs.io/en/stable/reference.html#dynamic-update-policies)
   can grant `grant registry-cutover name registry.example.org. CNAME;`.
   Keep the client key in BIND key-file format owned by the invoking
   user with mode 0400 or 0600 in a protected directory.
4. Install BIND 9.18 `dig` and `nsupdate` under the system path. Copy
   [route.example.json](route.example.json) to a trusted location.
   Supply the authoritative primary IP and TCP port, exact zone,
   expected TTL, alias, key name and absolute key path. Use lowercase
   names without trailing dots. Replace the two example pins with the
   SHA-256 digests of the corresponding **alias** leaf certificates in
   DER format. Derive each pin from the trusted deployment certificate,
   for example with `openssl x509 -in east-leaf.pem -outform DER | sha256sum`
   under `set -o pipefail`. Renewals require new pins and a fresh plan.

### Reviewed cut and return

```bash
regions=(--source harbor-east.example.org --target harbor-west.example.org
         --route /etc/harbor/route.json)
./failover.py promote "${regions[@]}"
# Review the DNS fields, destination, fences and content count first.
./failover.py promote "${regions[@]}" --apply "$PROMOTION_APPROVAL"
```

Plan mode reads signed DNS data, checks both direct admin paths and runs
full parity. The approval covers the direction, traffic configuration,
fences and inventory. Like `switchover.py`, it is a deterministic change
check. Restrict command access separately. Application repeats the checks,
fences both sites, rechecks parity and confirms both fences. It submits
one [conditional DNS update](https://www.rfc-editor.org/rfc/rfc2136.html)
requiring the expected old CNAME value. It rereads the signed authoritative
answer, then waits up to TTL plus 30 seconds between probe attempts for
the local resolver to reach the new alias certificate, the expected
anonymous registry challenge and healthy API. The certificate must also
pass normal TLS hostname and trust checks. Admin credentials go only to
the two direct hostnames. It verifies both fences again, opens just the
destination and repeats the DNS and HTTPS checks. Failure at that last
step triggers a best-effort re-fence.

Confirm the returned writer, test from independent client networks and
wait out caches before releasing isolation. DNS, Harbor and external
traffic controls are separate systems. The primary answer cannot prove
convergence of all replicas, load balancers or client caches. Verify
permissions, issuer, pull and controlled push independently. Re-establish
just one replication direction as described in [rollback](#failure-and-rollback).

To return, pause writes and reconcile any new data to the original source
under external isolation. Drain and disable replication again. Keep the
same site order and review a separate plan.

```bash
./failover.py rollback "${regions[@]}"
./failover.py rollback "${regions[@]}" --apply "$ROLLBACK_APPROVAL"
```

On any error, keep both sites isolated. Inspect the DNS primary and
every Core replica before retrying. Uncertain updates never cause blind
DNS reversals. If both sites are fenced and the CNAME already points to
the intended writer, a fresh manual plan rechecks everything and can
resume without a second DNS change. Do not reuse an earlier approval.
Unreachable regions require independent fencing and recovery decisions.

### Preapproved ingress failure watch

Use this only for a bounded maintenance period with external write
isolation, source writable internally, standby already read-only, both
sites healthy and policies drained. Review the full plan before arming.
The example uses a one-hour deadline. The maximum is 24 hours.

```bash
window=(--on-ingress-failure-until "$(( $(date +%s) + 3600 ))")
./failover.py promote "${regions[@]}" "${window[@]}"
./failover.py promote "${regions[@]}" "${window[@]}" --apply "$WATCH_APPROVAL" --watch
```

The watch polls once per minute. A cut requires three consecutive
HTTP 502, 503 or 504 responses from the alias health endpoint five
seconds apart with the pinned source certificate. It repeats that
sequence after rechecking content and the approved plan. A healthy
response before sustained failure leaves the writer alone. Transport
errors, unexpected responses, missed deadlines, changed plans and
failed checks stop processing. The watch exits after one promotion.
Omit `--watch` to test the trigger once. Expiry after fencing can leave
both sites closed. Always inspect state before lifting isolation.

### Unreachable primary

[Pre-authorized regional recovery](region-loss.md) can promote a verified
standby with a stopped or unreachable source. Approval requires both sites
while healthy. Activation requires fresh agreement from an independent
fencing authority and a separate replication controller. Their [HTTPS
adapters](evidence_server.md) cannot infer either fact from a timeout.
The [Linux appliance example](region-controller.md) supplies independent
observations for its supported disk layout. If the watcher stops during
a switch, follow the [journal recovery procedure](recovery-journal.md)
before retrying.
With asynchronous Harbor replication alone, use the operator-led recovery
procedure below.

### Regional drills

The deterministic tests run without DNS access. To require the local
signed DNS drill, use an unprivileged disposable Linux account with
BIND 9.18 `named`, `tsig-keygen`, `dig` and `nsupdate` on the path.
For both DNS and [PostgreSQL recovery](backup.md) in the suite, run

```bash
HARBOR_DNS_DRILL=1 HARBOR_RECOVERY_DRILL=1 ./test.sh
```

For a combined trial, also prepare the Linux [regression tools](../regression/README.md)
including a matching Core executable, migrations, PostgreSQL, Redis,
Distribution, BIND and GnuPG. Use only disposable local binaries and generated data.

```bash
work=$(mktemp -d)
python3 -I -B drill.py --core "$CORE" --migrations "$MIGRATIONS" \
  --report "$work/recovery.json"
cat "$work/recovery.json"
```

The [drill](drill.py) uses synthetic accounts, a private project and a
random 64 KiB payload. It runs these checks in order.

1. Push the same image to two independent local sites. Check parity and
   authenticated write fences, promote and roll back with signed BIND
   changes, and verify TLS health and registry token challenges.
2. Review a fresh plan and stop the original writer. Check that absent
   or one-sided evidence leaves the standby fenced. Two local TLS witnesses
   present matching simulated controller observations. Verify signed DNS
   cutover and promotion. Create accounts on the new writer and fence it.
3. Capture the fenced site's database, registry, sample configuration,
   encryption key and token signing key in a GnuPG archive. Shut down the
   remaining site and remove both directories **before** restoring.
4. Flip one byte of a copy. Confirm the restore refuses that copy without
   creating the destination or issuing a receipt. Restore the original
   into a new PostgreSQL cluster through a private socket. Check the
   receipt, database and files. Remove the role's database creation grant.
5. Start new Core, Redis and Distribution processes using the recovered
   database, objects and keys. The DB connection uses loopback TLS. Fresh
   listener configuration and internal credentials replace disposable
   endpoints. Check the write fence and private project settings. Verify
   freshly issued grants with the original signing public key. A robot with
   pull-only rights must retrieve the original manifest by tag and digest
   and match both blob lengths and hashes. Anonymous clients and an
   authenticated non-member must each be denied manifest and layer reads.

The optional `--report` requires an absolute path that does not yet exist.
The drill emits aggregate JSON after successful teardown. `seconds` includes
`dnsRoundTrip`, `offlinePromotion`, `capture`, `restore`, `bootAndVerify`
and `total`. The offline promotion starts after both controllers have
published their evidence. It excludes failure detection and fencing time.
`recoveryToVerifiedPull` measures the time from target database setup
through the verified image pull, including the negative archive check.
`archiveBytes` measures encrypted storage. `verifiedImageBytes` counts the
manifest once plus its referenced blobs. Check `deniedReads` and
`verifiedBlobs` for completed verification counts. A failed run exits
nonzero and cannot supply a successful result.

The test zone maps to loopback ports with per-run certificates. The
health endpoints for absent Portal, registryctl and Jobservice components
use stand-ins. The test populates both regions separately and simulates
the independent isolation and storage control planes. Measure
replication lag, public DNS propagation, real ingress, multi-node behavior,
object storage and production-sized recovery times in staging before
setting site recovery objectives.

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
   to fence the old writer including robots and automation. The standard
   failover command requires both sites. Without a pre-authorized
   [source-loss plan](region-loss.md), keep control manual. Pause outbound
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
