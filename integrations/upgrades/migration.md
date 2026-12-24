# Move from upstream Harbor 2.15.5 to Coderpunch 2.16.0

Use [migrate.py](migrate.py) for a **planned outage** on one independent
[HA site](../availability/README.md). The command checks an exact source
layout and two pinned upstream charts. It stops the old release, waits for
its Pods to go away, upgrades the chart, then checks the migrated database,
workloads and Harbor API. The target Core runs the migration on startup.

The [Harbor upgrade guide](https://goharbor.io/docs/2.16.0/administration/upgrade/)
describes the schema change at startup. The [chart upgrade guide](https://github.com/goharbor/harbor-helm/blob/v1.20.0/docs/Upgrade.md)
explains why an automatic database downgrade and Helm rollback are
unsupported. After a failed change, keep traffic isolated and follow
[offline recovery](#recover-after-a-failure).

## Compatibility

| Input | Accepted configuration |
| --- | --- |
| Source | Official Harbor 2.15.5, chart 1.19.5 and clean database schema 181 |
| Target | Signed `v2.16.0-cp.N` release, chart 1.20.0 and database schema 190 |
| Upstream images | Six original Docker Hub images and three retained upstream components on the target. The [digest file](upstream-pins.json) is pinned in the trusted checkout. |
| Custom images | Core, Portal and Jobservice from one signed release. [Cosign verification](../../signing/README.md) covers the inventory in preview and also all three image signatures, provenance and SBOMs before apply. |
| Topology | Five Helm-managed Deployments with three replicas each, Linux amd64, external PostgreSQL, Redis, S3 and existing Secrets, as in the HA example. |

The source uses the HA profile with all six images set to the official
2.15.5 repositories and digests. The profile, credentials and storage must
be compatible with both charts. The upstream pins are separately reviewed
inputs. The Coderpunch signing key covers the custom release only.
The tool rejects unrecognized versions, images, chart or migration input,
configuration drift and custom values outside this profile. A site already
on Coderpunch 2.16.0 should use the [same-base rollout](README.md).
Future Harbor versions need their own chart review and rehearsal.

## Prepare the outage

1. Use trusted binaries and a private maintenance host. Install Python 3.11+,
   PyYAML, Helm 3 or 4, Cosign 3.1.7, kubectl, PostgreSQL 16 client tools,
   Bash, curl and sha256sum. The operator needs Helm administration for this
   release, read access to the namespace, Deployments, Pods and horizontal
   autoscalers, and get, create and patch access to the upgrade lock ConfigMap.
2. Review the [source](https://github.com/goharbor/harbor/releases/tag/v2.15.5)
   and [target](https://github.com/goharbor/harbor/releases/tag/v2.16.0) release notes,
   [schema 190 SQL](https://github.com/goharbor/harbor/blob/e69b1bfab9c945cdbddf74d04d19200011108af0/make/migrations/postgresql/0190_2.16.0_schema.up.sql),
   storage configuration, chart manifests and image changes. Budget time,
   disk space and WAL for table rewrites and index creation. Check database
   ownership and migration rights. Rehearse the outage on a restored copy of
   the site first. The [synthetic SQL drill](drill_schema.md) tests the schema
   and probes independently of the site.
3. Use a separate PostgreSQL login for the read-only checks. Grant CONNECT
   on `registry`, USAGE on the public schema and the following minimum reads.
   The Harbor database owner retains migration privileges. The helper runs
   only SELECT statements against the host named in the reviewed site file
   on port 5432 with certificate and hostname verification.

   ```sql
   GRANT SELECT ON public.schema_migrations, public.role TO schema_reader;
   GRANT SELECT (role) ON public.project_member TO schema_reader;
   GRANT SELECT (report) ON public.sbom_report TO schema_reader;
   ```
4. Start on a standby. Stop automation, other administrators, competing
   reconcilers, autoscaling, replication and jobs that can write. Drain
   outstanding requests. Set Harbor to read-only. Independently isolate the
   public endpoints, other writers and background processes. Keep the
   operator's private Harbor, PostgreSQL and Kubernetes endpoints reachable.
   The two probe rounds and namespace lock cannot enforce external isolation.
5. With writes still blocked, create an [encrypted backup and verify its
   restore](../availability/backup.md). Match the site hostname and current
   deployed Helm revision. Include a frozen export of the registry prefix,
   protected configuration, credentials and the infrastructure recovery plan.
   Preserve the archive, SHA-256 and restore receipt through trusted channels.
   Both input files must be regular files owned by the operator with mode
   0600. The restored backup must be less than 24 hours old. Keep an
   independent off-site copy.

## Preview and review

Start in `integrations/upgrades`. Obtain the signed `release.json` and
`release.sigstore.json` for the desired tag in `TARGET_DIR`. Set `SITE` to
the reviewed site JSON, `PG_ROOT_CA` to the database server trust bundle,
`NAMESPACE_UID` and `REVISION` from the intended cluster and Helm history.
Use a trusted kubeconfig with stable context mapping. The example uses
`harbor` as both namespace and release.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
./prepare-migration.sh "$work"
less "$work/190.sql"

plan=(--source-chart "$work/source.tgz" --chart "$work/harbor.tgz"
      --migration-sql "$work/190.sql" --site "$SITE"
      --pg-root-ca "$PG_ROOT_CA" --pg-user schema_reader
      --target "$TARGET_DIR" --target-tag "$TARGET_TAG"
      --context "$CONTEXT" --namespace harbor --namespace-uid "$NAMESPACE_UID"
      --release harbor --revision "$REVISION"
      --archive "$ARCHIVE" --receipt "$RECEIPT")
python3 -I -B migrate.py "${plan[@]}" >"$work/plan.json"
```

The [preparation script](prepare-migration.sh) fetches the official charts
and the reviewed SQL. The [test instructions](README.md#failure-and-recovery)
list offline cache variables. The command never executes the downloaded SQL
against the site. The offline preview checks the pinned file and binds it
to the plan. Compare the plan's `source.values` with the release's saved
user overrides. Confirm the release, site, namespace UID, source revision,
chart hashes, image references, signed commit, database CA hash, checkpoint
and outage. Verify upstream image provenance separately. Review the approval
hash manually. A plan hash detects changes to inputs and grants no access
to the cluster.

## Apply a reviewed migration

Set `HARBOR_USER` and `HARBOR_PASSWORD_FILE` as in the backup procedure.
Provide a separate mode 0600 libpq passfile for the database probe account,
restricted to the intended hostname, port, database and username. Pass
`APPROVAL` from the reviewed record only after the outage and restore
rehearsal have been approved. Keep credential files outside this checkout.

```bash
python3 -I -B migrate.py "${plan[@]}" --apply "$APPROVAL" \
  --kubeconfig "$KUBECONFIG_FILE" --pg-passfile "$PROBE_PASSFILE" \
  --migration-reviewed --traffic-isolated
```

* **Preflight** verifies the approved plan, image evidence, cluster identity,
  original Helm release, Deployment ownership and health, site read-only
  probes, paused replication, absence of autoscaling and schema 181. It
  rejects dirty versions, duplicate case-insensitive roles, orphan member
  roles and SBOM documents that cannot be converted to JSONB.
* **Revision N+1** uses the original pinned 1.19.5 chart with only the five
  replica counts changed to zero. This also temporarily removes the five
  disruption budgets. The tool waits for each observed generation, zero
  replicas and no matching Pods, including terminating Pods. It repeats
  the schema and drain checks and verifies checkpoint freshness.
* **Revision N+2** applies 1.20.0 with all six target image references and
  restores the original replica counts and disruption budgets. Only image
  references, version labels and known checksum annotations may differ from
  the original render. Both Helm upgrades disable hooks, retain full history
  and wait up to 20 minutes each. Core runs the database upgrade. The tool
  checks the final Helm state, rollout, Harbor write denials and schema 190
  before releasing the lock.
* **After success** verify login, known image pulls and digests, scan results,
  audit delivery and monitoring independently before switching traffic.
  The tool leaves writes blocked. Schedule other sites separately.

## Recover after a failure

Treat the first Helm write as the start of a potentially irreversible
transition. A failed or interrupted attempt retains the cooperative lock.
Inspect the lock's owner, Helm history, deployed Pods and the migration ledger.
Preserve logs privately. Keep the external fence in place even if the API
fails. Never retry by applying a stale approval or rolling back only the images.

If state is uncertain, isolate every writer and recover the original version
on separate infrastructure from the checked archive. Use fresh database
and registry targets, restore the matching configuration and Secrets, and
follow the [recovery procedure](../availability/backup.md). Verify the old
schema and stored data, then test the recovered service independently.
Reconcile any stale lock under the [operator procedure](README.md#failure-and-recovery)
only once the previous attempt has ended. Generate a fresh checkpoint and
plan before retrying.
