# Move signed 2.15.5-cp.12 to 2.16.0

This procedure supports one Coderpunch source on Linux amd64. The release
is [v2.15.5-cp.12](https://github.com/coderpunch/harbor-extensions/releases/tag/v2.15.5-cp.12),
chart 1.19.5, schema 181. The target must be a signed `v2.16.0-cp.N`
release with integer N of at least 14, chart 1.20.0 and schema 190.
Schedule a write outage. Recovery requires an offline restore.
Other builds, chart edits and partial conversions require a separate review.

## Identify the installed profile

Preserve the [HA layout](../availability/README.md), release name, external
services, keys and settings throughout. Select exactly one installed profile.

| Installed Core configuration | Additional argument |
| --- | --- |
| Base HA with no managed extension tables | None |
| Feature management and organizations both enabled | `--management-profile` |
| Both flags plus package, transfer and worker Secret mounts | `--service-profile /private/services.json` |

The last profile uses the [reviewed mounting rules](../availability/feature-profile.md)
and the [exact service shape](cp12-services.example.json). Replace the example
Secret names and file lists with the deployed ones. The planner accepts
only those three Secret references and the two enabled flags. It rebuilds
both charts from the pinned upstream archives, includes the derived hashes
in the plan and compares the actual mounted settings in every Core,
Portal and Jobservice replica. No Portal overrides are supported.
Check immutable, versioned Secrets and companion file contents independently.
The planner never retrieves their contents. Do not add flags, replace keys
or change application configuration as part of this upgrade.

## Prepare and preview

Follow [preparation for the 2.15 migration](migration.md#prepare-the-change),
including the independent write fence and [private restore proof](../availability/capture.md#prove-private-access-before-an-upgrade).
Use cp.12 Core and its original migrations for that proof. The checkpoint must
record the exact [cp.12 amd64 Core hash](stock.py). Keep a matching snapshot of
the Redis job queue, registry storage and configuration with the database.
Drain workers, inventory pending tasks and scheduled transfers, and block
outbound execution until operators have reviewed the upgraded state.

Grant the probe login these additional reads. Use the last grant only
for the two managed profiles. Revoke temporary privileges after the change.

```sql
GRANT SELECT (id, name, disabled) ON public.robot TO schema_reader;
GRANT SELECT (id, repository_id, digest) ON public.artifact TO schema_reader;
GRANT SELECT (id, repository_id, artifact_id, name) ON public.tag TO schema_reader;
GRANT SELECT ON public.cp_features_v1, public.cp_feature_changes_v1,
  public.cp_orgs_v1, public.cp_org_changes_v1, public.cp_org_members_v1,
  public.cp_org_projects_v1, public.cp_org_policy_v1 TO schema_reader;
```

From `integrations/upgrades`, set `SOURCE_VERSION=2.15.5`. Follow
[preview and review](migration.md#preview-and-review) through the construction
of the `plan` array. **Before invoking migrate.py**, append the signed
source and any profile argument. For example, for a service installation
with the matching reviewed file, use

```bash
plan+=(--source-release fixtures/cp12 --service-profile /private/services.json)
python3 -I -B migrate.py "${plan[@]}" >"$work/plan.json"
```

The [included public inventory](fixtures/cp12/release.json) and its detached
bundle come from the original release. The planner verifies both releases
with Cosign and pins the exact source inventory bytes, tag and commit.
Check all six source images against Helm history. Review the three original
upstream pins separately. Apply also verifies signatures, provenance and
SBOM attestations for Core, Portal and Jobservice on **both** sides.
Optional [reader routing](read-routing.md) still requires independent access
review. Only OCI reads are covered by that route.

## Apply and recover

Use the same array and [reviewed apply procedure](migration.md#apply-a-reviewed-migration).
The two Helm writes drain the original release and then start the target.
At preflight, after drain and after schema migration, PostgreSQL computes a
[stable digest](custom_state.py) of robot identities and disabled flags,
artifact identities and digests, tag bindings and the managed tables if
enabled. Only the digest leaves the database. Check query cost first on a
restored copy. Any mismatch after shutdown keeps the lock and external fence.
Follow [offline recovery](migration.md#recover-after-a-failure) after a failure.
Never restore only the old images against a migrated database.

While fenced, verify robot permissions, private reads, package payloads,
organization policy enforcement, actual job inventory and credential mounts.
The SQL digest cannot establish credential validity, blob integrity or Redis
contents. Earlier transfer jobs can lack a binding to their mounted profiles.
Review each scheduled task against its original source and destination.
Stop and recreate legacy schedules with the approved current fingerprint
before enabling any outbound execution. Verify login, scans, audit delivery
and monitoring before returning traffic. A successful run leaves writes blocked.

## Rehearse with local services

Use a disposable unprivileged Linux amd64 account. Prepare the
[Core trial dependencies](drill_schema.md#exercise-the-real-core-binaries),
Distribution, bcrypt, Redis CLI, and the [guest dependencies and pinned
assets](../regression/nodes/README.md). Use approved Core and Jobservice
executables extracted from the signed Linux amd64 images. Verify the target
executables independently. Give absolute paths to the paired executables,
the full pinned 2.16 migration directory and the folder with `vmlinuz`
and static `busybox`.

```bash
python3 -I -B drill_custom.py --source-core "$CORE12" --source-jobservice "$JOBS12" \
  --core "$TARGET_CORE" --jobservice "$TARGET_JOBS" \
  --migrations "$SQL_DIRECTORY" --assets "$GUEST_DIRECTORY"
```

The trial pins both original binaries, starts loopback Core, Distribution,
PostgreSQL and Redis and confines Jobservice to a disposable QEMU guest.
It exercises robot pulls and denied pushes, a private Maven POM backed by
OCI, an organization policy and a scheduled transfer. It checks schema 190,
the retained state, replacement of a legacy schedule after profile review,
new writes and separate recovery of schema 181 from
a database dump, Redis snapshot and filesystem copy. It uses generated
credentials and local files. It does not execute a transfer, exercise a
Kubernetes deployment, test object storage failover or authorize a live upgrade.
