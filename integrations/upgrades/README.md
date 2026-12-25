# Guarded Harbor upgrades

Select the procedure for the installed release. Both tools default to offline
preview and keep the site read-only after an approved change.

| Installed version | Destination | Procedure | Recovery policy |
| --- | --- | --- | --- |
| Coderpunch 2.16.0, chart 1.20.0 | Later Coderpunch build on the same base | [Image rollout](#same-base-image-rollout) | One guarded Helm rollback for compatible persistent state |
| Coderpunch 2.15.5 cp.12, chart 1.19.5 | Signed Coderpunch 2.16.0, chart 1.20.0 | [Signed 2.15.5 cp.12 migration](custom-migration.md) | Writes paused. Offline recovery only |
| Official Harbor 2.16.0, chart 1.20.0 | Signed Coderpunch 2.16.0, chart 1.20.0 | [Rolling adoption of the three custom images](migration.md) | Fenced transition with offline recovery |
| Official Harbor 2.15.0, 2.15.1, 2.15.2, 2.15.4 or 2.15.5, matching pinned HA chart | Signed Coderpunch 2.16.0, chart 1.20.0 | [Schema migration](migration.md) | Writes paused. Plan a full outage or [serve pulls from a standby](read-routing.md). Offline recovery only |

Other upstream transitions require separate review and pins. Read the
[schema rehearsal](drill_schema.md) to try all three starting schemas on disposable
PostgreSQL instances. The optional [reader procedure](read-routing.md)
adds live inventory, access and DNS checks to the otherwise offline preview.

## Same-base image rollout

`rollout.py` automates a single rolling Helm upgrade and, when safe, one
rollback on failure. Preview is offline. Apply requires the exact approval
fingerprint, an explicit cluster and confirmation that both builds can read
the same persistent state. Each site needs its own review and checkpoint.

## Scope and prerequisites

* Use the [HA overlay](../availability/README.md) installed with Helm,
  chart 1.20.0, upstream Harbor 2.16.0 and six immutable index pins.
  Sites using a [reviewed feature profile](../availability/feature-profile.md)
  must supply the same profile for both releases. Other overrides are rejected.
  This path changes only Core, Portal and Jobservice within the same upstream
  version. Registry, Registryctl and Exporter keep their upstream pins.
  Deploy the separate Events bridge independently.
* Use Python 3.11+, PyYAML, Helm 3 or 4, compatible kubectl and
  [Cosign 3.1.7](../../signing/README.md). Use trusted binaries, a trusted
  checkout and a private maintenance host. Verify the publisher key through
  an independent channel. Preserve the original chart, values, image pins
  and Helm history. Supply working read access to both GHCR releases.
* Review the signed commits, scan results, migrations, API compatibility and
  mixed-version behavior. Rehearse against restored data first. A shared
  upstream version alone cannot guarantee rollback safety. Use a separate
  maintenance procedure if either version changes persistent formats, keys,
  schemas, chart resources or configuration incompatibly.
* Update the standby first. Stop other administrators, GitOps reconcilers,
  switchover and rotation jobs. Allow surge capacity. Fence external writes
  at every path, enable global read-only mode, pause replication and drain
  inflight work, garbage collection, retention and background mutations.
  Preserve these controls through verification or recovery.
* Follow the [backup and isolated restore procedure](../availability/backup.md).
  [Prove private access before an upgrade](../availability/capture.md#prove-private-access-before-an-upgrade)
  and supply the resulting readiness receipt. A basic restore receipt alone
  no longer authorizes an upgrade. The isolated pull uses a restored signing
  key and synthetic site settings. Verify feature Secret contents and each
  enabled authentication method separately in a disposable environment.
  Set its revision to the current Helm revision as a decimal string. Transfer
  the encrypted archive and successful restore receipt through a trusted
  channel. Both files must be operator-owned regular files with mode 0600.
  The archive must be under 24 hours old and match the receipt's SHA-256,
  site and revision. A local receipt records a trusted operator's rehearsal.
  It cannot independently authenticate the recovery host. Keep a protected
  copy off site.

## Review the offline plan

Use Bash in this directory. Save the signed `release.json` and
`release.sigstore.json` for each exact tag in separate directories. Reuse
the reviewed `site.json` and three upstream digests in `official.json`
from the HA installation. Obtain the current revision from Helm history and
the namespace UID from the intended cluster. In this example the release
and namespace are both named `harbor`.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
../availability/chart.sh "$work/harbor.tgz"
kubectl --kubeconfig "$KUBECONFIG_FILE" --context "$CONTEXT" \
  get namespace harbor -o jsonpath='{.metadata.uid}{"\n"}'
helm --kubeconfig "$KUBECONFIG_FILE" --kube-context "$CONTEXT" \
  --namespace harbor history harbor --max 1

plan=(--context "$CONTEXT" --namespace harbor --namespace-uid "$NAMESPACE_UID"
      --release harbor --revision "$REVISION"
      --chart "$work/harbor.tgz" --site "$SITE" --official "$OFFICIAL"
      --current "$CURRENT_DIR" --target "$TARGET_DIR" --target-tag "$TARGET_TAG"
      --archive "$ARCHIVE" --receipt "$RECEIPT")
# Set FEATURES to the reviewed JSON path for a feature-enabled installation.
if [[ -n ${FEATURES:-} ]]; then plan+=(--features "$FEATURES"); fi
python3 -B rollout.py "${plan[@]}"
```

The two lookup commands above are read-only. The planner itself uses no
cluster credentials. It verifies the chart and key checksums and both
inventory signatures, validates increasing build numbers, renders both
charts and rejects changes outside the three image fields. Compare every
deployment, digest, source revision, backup and site in the output to the
approved maintenance record. The approval hash detects changes to the
plan. Protect access to the runner and credentials separately.

Always pass the original upstream archive as `--chart`. With `--features`,
compare `preparedChartSHA256` with the chart prepared during installation.
Review each Secret name, selected key and switch in `features`. Keep the
profile, generated templates and referenced Secrets fixed throughout the
operation. Change settings in a separate rollout. A changed profile requires
a new plan even if the image tags are unchanged.

## Apply the reviewed plan

Supply `HARBOR_USER` and `HARBOR_PASSWORD_FILE` in the environment for the
same site administrator used by the availability checks. Use a trusted
single kubeconfig with stable context mapping and TLS verification.
The runner needs namespace read access, Helm release and managed resource
permissions, Deployment read/watch access and get/create/patch on the
namespace lock ConfigMap. The feature profile also requires Pod list access
and read access to the generated Portal flags ConfigMap when enabled.
Set `APPROVAL` to the reviewed hash. Never pipe
the preview automatically into apply.

```bash
python3 -B rollout.py "${plan[@]}" --kubeconfig "$KUBECONFIG_FILE" \
  --apply "$APPROVAL" --rollback-compatible
```

1. Apply recomputes the plan and verifies signatures, SLSA v1 and SPDX
   attestations on all six custom image references across both builds.
   This follows the [publisher trust model](../../signing/README.md),
   including its lack of public transparency and trusted timestamps.
   The upstream lock is operator-reviewed. These checks do not run a new
   vulnerability scan.
2. Verify the namespace UID and claim `harbor-extensions-upgrade-lock`
   through exclusive creation or a conditional JSON patch. This lock only
   serializes cooperating upgrades. Keep all other writers stopped.
3. Require the expected deployed Helm revision, original values and stored
   manifests, exact Deployment images and ownership, three healthy replicas of all five
   workloads, correct site URL, healthy Harbor API, read-only mode and
   drained replication. Three invalid project creation probes must receive
   Harbor's specific read-only denial. Verify isolation at every replica
   independently. For profiled sites the runner checks Core, Jobservice and
   Portal Deployment templates and each ready Pod's image, command, arguments,
   environment, volume sources and mounts against the render. It also checks
   the live Portal flags, UID, file group and service account token setting.
   This inspects references only. Test authentication, jobs and private
   access independently to verify the referenced data. Apply the pinned
   chart with full reviewed values,
   hooks disabled, retained history and a 20-minute Helm timeout. Kubernetes
   rolls Deployments concurrently. There is no zero-downtime guarantee.
4. Wait for rollout and repeat release, readiness and API checks. Success
   reports the new revision and leaves writes fenced. Verify login, signed
   pulls, application behavior and monitoring before proceeding to another
   site. Resume traffic and replication under the site runbook.

## Failure and recovery

A nonzero exit always requires investigation. Keep traffic isolated. If Helm
stayed on the original revision, the runner checks it again. If the exact
next revision is failed or deployed and both stored releases still match
the trusted renders, it attempts one Helm rollback to the reviewed revision
and verifies recovery at the next revision. A successful rollback still
returns failure. There is no automatic database or object-store restore.

A pending operation, lost lock, unexpected history, interruption or failed
recovery can leave the lock occupied. Inspect Helm history, stored manifests,
Pods, Harbor state and running maintenance processes before intervening.
Never clear an active lock. After reconciling the site, an administrator
can conditionally reset the stale ConfigMap's `data.owner` to an empty
string while checking its UID and old owner. Take a new checkpoint and
review a new plan for any changed revision. Follow the separate recovery
procedure if persisted data is incompatible.

## Test the procedures

Run `./test.sh` for all six real Helm chart versions and simulated registry,
Harbor, Kubernetes, PostgreSQL and Helm mutation boundaries. This downloads
the six charts and two SQL files. For an offline run, set `HARBOR_CHART_TGZ`
to the trusted 1.20.0 package and `HARBOR_STOCK_CACHE` to a directory with
the following files in their original names.

* `harbor-1.19.0.tgz`, `harbor-1.19.1.tgz`, `harbor-1.19.2.tgz`,
  `harbor-1.19.4.tgz`, `harbor-1.19.5.tgz`
* `0181_2.15.3_schema.up.sql` and `0190_2.16.0_schema.up.sql`

`HARBOR_PREVIOUS_CHART_TGZ` and `HARBOR_MIGRATION_SQL` override the selected
source chart (1.19.5 for the full test suite) and schema 190 script. The
[preparation helper](prepare-migration.sh) always checks the pinned
digests. No cluster or credentials are required. For real SQL execution and
backup verification, run the [PostgreSQL drill](drill_schema.md) separately.
