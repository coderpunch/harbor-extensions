# Move from stock Harbor to Coderpunch 2.16.0

For a Coderpunch 2.15.5-cp.12 installation, use the [signed source procedure](custom-migration.md).

Use [migrate.py](migrate.py) to transition one independently fenced
[HA site](../availability/README.md). The command verifies an exact source
layout, the signed target, image references, PostgreSQL state, Helm
history and the recovery checkpoint. Keep traffic isolated and the site
read-only during both procedures.

* **From 2.15** pause writes. Plan a full outage or prepare a separate
  [read-only standby](read-routing.md) to keep serving OCI pulls.
  The command stops all five source Deployments,
  drains Pods and applies the target chart. Core migrates the database on
  startup. The tool checks the upgraded database, workloads and Harbor API.
* **From stock 2.16.0** allow rolling replacement of Core, Jobservice and
  Portal on the same chart. The tool rejects changes outside the three
  image references. It checks schema 190 before and after rollout. Review
  mixed-version behavior first and keep extensions disabled until the
  transition is verified. A rolling change can still interrupt service.

The [Harbor upgrade guide](https://goharbor.io/docs/2.16.0/administration/upgrade/)
describes the schema change at startup. The [chart upgrade guide](https://github.com/goharbor/harbor-helm/blob/v1.20.0/docs/Upgrade.md)
explains why an automatic database downgrade and Helm rollback are
unsupported. After a failed change, keep traffic isolated and follow
[offline recovery](#recover-after-a-failure).

## Compatibility

| Stock Harbor | Source chart | Required clean schema | Reviewed SQL changes |
| --- | --- | --- | --- |
| [2.15.0](https://github.com/goharbor/harbor/releases/tag/v2.15.0) | 1.19.0 | 180 | 181, 190 |
| [2.15.1](https://github.com/goharbor/harbor/releases/tag/v2.15.1) | 1.19.1 | 180 | 181, 190 |
| [2.15.2](https://github.com/goharbor/harbor/releases/tag/v2.15.2) | 1.19.2 | 180 | 181, 190 |
| [2.15.4](https://github.com/goharbor/harbor/releases/tag/v2.15.4) | 1.19.4 | 181 | 190 |
| [2.15.5](https://github.com/goharbor/harbor/releases/tag/v2.15.5) | 1.19.5 | 181 | 190 |
| [2.16.0](https://github.com/goharbor/harbor/releases/tag/v2.16.0) | 1.20.0 | 190 | None |

The table describes migration sources. See the separate [security support
policy](../../SECURITY.md) for maintained versions. The
[upstream chart index](https://helm.goharbor.io/index.yaml) has no
matching 1.19.3 package. Do not substitute a different chart for 2.15.3.

The target is one signed `v2.16.0-cp.N` release on chart 1.20.0 and schema
190. [Cosign verification](../../signing/README.md) covers the signed
inventory in preview and all three custom image signatures, provenance and
SBOMs before apply. Both sides require five Deployments of three replicas
each, Linux amd64, external PostgreSQL, Redis, S3 and existing Secrets.
Verify scheduling on amd64 nodes. The earlier 2.15 image references point
directly to single-platform manifests.

The source uses the HA profile with all six images set to the official
[repositories and digests](upstream-pins.json) for the installed version.
The [stock profiles](stock.py) pin every chart and SQL file. Confirm
credentials and storage compatibility with both charts. Review the
upstream pins independently. The Coderpunch signing key covers the custom release only.
The tool rejects unrecognized versions, images, chart or migration input,
configuration drift and custom values outside this profile. A site already
on Coderpunch 2.16.0 should use the [same-base rollout](README.md).
Future Harbor versions need their own chart review and rehearsal.

## Prepare the change

1. Use trusted binaries and a private maintenance host. Install Python 3.11+,
   PyYAML, Helm 3 or 4, Cosign 3.1.7, kubectl, PostgreSQL 16 client tools,
   Bash, curl and sha256sum. The operator needs Helm administration for this
   release, read access to the namespace, Deployments, Pods and horizontal
   autoscalers, and get, create and patch access to the upgrade lock ConfigMap.
2. Review the installed version linked above
   and [target](https://github.com/goharbor/harbor/releases/tag/v2.16.0) release notes,
   [schema 181 SQL](https://github.com/goharbor/harbor/blob/e69b1bfab9c945cdbddf74d04d19200011108af0/make/migrations/postgresql/0181_2.15.3_schema.up.sql)
   and [schema 190 SQL](https://github.com/goharbor/harbor/blob/e69b1bfab9c945cdbddf74d04d19200011108af0/make/migrations/postgresql/0190_2.16.0_schema.up.sql),
   where applicable. Inspect the storage and rendered changes. Budget time,
   disk space and WAL for table rewrites and index creation. Check database
   ownership and migration rights. Rehearse the outage on a restored copy of
   the site first. The [synthetic SQL drill](drill_schema.md) tests the schema
   and probes independently of the site. The [Core drill](drill_schema.md#exercise-the-real-core-binaries)
   also tests user and project access before and after a cold restore.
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
   independent off-site copy. [Prove private access before an
   upgrade](../availability/capture.md#prove-private-access-before-an-upgrade)
   with the original Core and migrations. Supply the resulting
   `readiness-*.json` as `RECEIPT`. The basic restore receipt is insufficient.

## Preview and review

Start in `integrations/upgrades`. Obtain the signed `release.json` and
`release.sigstore.json` for the desired tag in `TARGET_DIR`. Set `SITE` to
the reviewed site JSON, `PG_ROOT_CA` to the database server trust bundle,
`NAMESPACE_UID` and `REVISION` from the intended cluster and Helm history.
Set `SOURCE_VERSION` to an installed version from the table, without a leading
`v`. Both helpers default to `2.15.5` when the version argument is omitted.
Use a trusted kubeconfig with stable context mapping. The example uses
`harbor` as both namespace and release.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
./prepare-migration.sh "$work" "$SOURCE_VERSION"
sql=()
if [[ -e "$work/181.sql" ]]; then
    less "$work/181.sql"
    sql+=(--migration-181-sql "$work/181.sql")
fi
if [[ -e "$work/190.sql" ]]; then
    less "$work/190.sql"
    sql+=(--migration-sql "$work/190.sql")
fi

plan=(--source-version "$SOURCE_VERSION" --source-chart "$work/source.tgz"
      --chart "$work/harbor.tgz" "${sql[@]}" --site "$SITE"
      --pg-root-ca "$PG_ROOT_CA" --pg-user schema_reader
      --target "$TARGET_DIR" --target-tag "$TARGET_TAG"
      --context "$CONTEXT" --namespace harbor --namespace-uid "$NAMESPACE_UID"
      --release harbor --revision "$REVISION"
      --archive "$ARCHIVE" --receipt "$RECEIPT")
python3 -I -B migrate.py "${plan[@]}" >"$work/plan.json"
```

The command above previews the ordinary procedure. If you need to maintain
reads during a schema migration, follow [the separate reader procedure](read-routing.md)
before applying anything. It adds live DNS and HTTPS checks, requires a new
approval and moves only the reader alias while both sites stay frozen.

The [preparation script](prepare-migration.sh) fetches the official charts
and the reviewed SQL. The [test instructions](README.md#test-the-procedures)
list offline cache variables. The command never executes the downloaded SQL
against the site. The preview records every required SQL digest in the plan
and rejects missing or extraneous SQL. Use a fresh approval for each
source. Earlier plan hashes are invalid. Compare the plan's `source.values`
with the saved Helm overrides. Confirm the release, site, namespace UID, source revision,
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
  probes, paused replication, absence of autoscaling and the source schema.
  Schema 180 uses integer revisions and timestamps on three legacy columns.
  Later schemas use bigint. The probe verifies these types independently
  of the version ledger. It rejects dirty versions, role names that differ
  only by case, orphan role references and SBOM documents that cannot
  be converted to JSONB.
* **From 2.16.0** the single rolling update uses revision N+1 and retains
  the existing disruption budgets and replica counts. The registry,
  registry controller and exporter keep their upstream references.
  The postflight checks the release history, restored readiness, write
  denials and unchanged database schema before unlocking.
* **From 2.15, revision N+1** uses the original pinned chart with only the five
  replica counts changed to zero. This also temporarily removes the five
  disruption budgets. The tool waits for each observed generation, zero
  replicas and no matching Pods, including terminating Pods. It repeats
  the schema and drain checks and verifies checkpoint freshness.
* **From 2.15, revision N+2** applies 1.20.0 with all six target image references and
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
transition. Neither stock procedure runs an automatic Helm rollback. A failed or
interrupted write retains the cooperative lock.
Inspect the lock's owner, Helm history, deployed Pods and the migration ledger.
If an independent reader was enabled, [check the DNS route](read-routing.md#recover-a-reader-route)
and preserve that read-only service while recovering the primary.
Preserve logs privately. Keep the external fence in place even if the API
fails. Never retry by applying a stale approval or rolling back only the images.

If state is uncertain, isolate every writer and recover the original version
on separate infrastructure from the checked archive. Use fresh database
and registry targets, restore the matching configuration and Secrets, and
follow the [recovery procedure](../availability/backup.md). Verify the old
schema and stored data, then test the recovered service independently.
Reconcile any stale lock under the [operator procedure](README.md#test-the-procedures)
only once the previous attempt has ended. Generate a fresh checkpoint and
plan before retrying.
