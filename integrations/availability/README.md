# Regional availability and recovery

Deploy one independent [Harbor HA installation](https://goharbor.io/docs/2.16.0/install-config/harbor-ha-helm/)
per region. Keep a **single writable origin per project** and replicate its
immutable releases to one or more standby sites. A standby accepts writes
from the replication account only. Route clients to a regional DNS name.
No script here deploys a cluster, moves traffic or promotes a standby.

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
3. During a regional outage, fence the old writer including robots and
   automation. Pause outbound replication where possible. Verify the
   standby independently, identify any missing releases and obtain an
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
