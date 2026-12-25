# Coderpunch Harbor extensions

This project builds opt-in extensions against a pinned [upstream Harbor](https://github.com/goharbor/harbor)
release. A single [release](https://github.com/coderpunch/harbor-extensions/releases)
covers Linux amd64 and arm64. Deploy only the components you need. The
registry and other unmodified services keep their matching upstream images.

| Image under `ghcr.io/coderpunch/` | Role |
| --- | --- |
| `harbor-core` | Registry access, package caching, organizations, scan reports, federation, audit and database extensions |
| `harbor-jobservice` | Native SFTP and model transfers, periodic scheduling and database extensions |
| `harbor-portal` | Branding, bookmarks, delegated administration and security dashboards |
| `harbor-events` | Optional standalone event delivery service |

New installations should follow **main** on Harbor 2.16. For existing
2.15.5 sites, the [2.15 security branch](https://github.com/coderpunch/harbor-extensions/tree/maintenance/2.15)
maintains the earlier cp.10 feature set. Check [supported versions](SECURITY.md)
before choosing images. Switching to an earlier image cannot reverse a database migration.

## Choose a feature

| Guide | What changes when enabled |
| --- | --- |
| [Feature administration](features/administration/README.md) | Manage branding, package routes, cache freshness, ranked project links, robot bindings and transfer schedules. Review change history. |
| [Organizations](features/organizations/README.md) | Delegate budgets and roles across private hosted and proxy projects. Pin upstream registry IDs, assign groups, authorize project robots and enforce inherited scanning, SBOM, signature and severity rules. |
| [Security reports](features/reporting/README.md) | Inspect scan coverage, stale results, CVEs and project policy settings. Filter by organization or project and export findings or coverage. |
| [Federated robot accounts](features/workload-identity/README.md) | Exchange workload tokens for scoped registry access. Choose OIDC discovery, fixed endpoints or offline keys. Opt robots into REST access and [delegate specific project bindings](features/workload-identity/delegation.md). |
| [Linked projects](features/linked-projects/README.md) | Follow authorized OCI reads across projects. Opt npm, Maven and Cargo into [linked reads](features/packages/linked.md). [Copy selected OCI content](integrations/linked-replication/README.md) into matching or flattened projects. |
| [Package repositories](features/packages/README.md) | Cache npm, PyPI, Maven, Cargo, Nix, Go and Homebrew packages on demand as Harbor OCI artifacts. Proxy signed [Go checksum data](features/packages/sumdb.md). Inspect packages and client commands in the [Portal](portal/packages.md). |
| [Pull policy](features/policy/README.md) and [admission policy](deploy/policy/README.md) | Check scan freshness, severity and fix availability in Core. Verify signatures, provenance and SBOMs at Kubernetes admission with Kyverno. |
| [Conditional immutability](features/conditional-immutability/README.md) | Protect tags by recent push, last recorded pull or count per repository. |
| [Audit export](features/audit/README.md) | Add client metadata, JSON logs and OTLP export. Opt into a PostgreSQL journal for durable export of native and extension changes, delivery retries and reconciliation. |
| [Package approvals](features/packages/review.md) | Require publisher signatures and [reviewer decisions](integrations/package-review/README.md) tied to the project, source and exact bytes for supported Harbor-backed routes. |
| [PostgreSQL](features/database/README.md) | Export connection pool metrics and use AWS RDS IAM authentication in Core and Jobservice. Check all other database clients before switching credentials. |
| [Job scheduling](features/scheduling/README.md) | Spread periodic work to reduce synchronized starts. |
| [Portal](portal/README.md) | Customize the login screen and theme, save bookmarks and filters, and validate, export or save robot bindings. |
| [Native SAML](features/web-saml/README.md) | Sign in directly through one SAML identity provider using explicit mappings to existing non-admin accounts and groups. Keep Harbor in database authentication mode. |
| [Brokered SSO and project administration](integrations/access/README.md) | Use OIDC to broker multiple providers through Keycloak. Reconcile group roles and quotas after reviewing a plan. |
| [Events and search](integrations/events/README.md) | Forward webhooks and [selected audit events](integrations/events/README.md#forward-core-audit-events) to HTTPS, Kafka, SQS, SNS, Pub/Sub, Splunk HEC and OpenSearch or Elasticsearch with persistent retries. |
| [SFTP replication](features/sftp/README.md) | Export or restore OCI archives using native Jobservice profiles with pinned SSH host keys and digest verification. A [standalone exporter](integrations/sftp/README.md) is also available. |
| [Model sync](features/model-sync/README.md) | [Preview and approve](features/transfers/README.md) the source and destination before queuing or scheduling commit-pinned Hugging Face imports through Jobservice. A [standalone importer](integrations/model-sync/README.md) is also available. |
| [Backup](integrations/availability/capture.md) | Coordinate writes, capture configuration, PostgreSQL and local registry files or a [versioned S3 export](integrations/availability/s3_export.md), then verify an isolated restore. |
| [Regional availability](integrations/availability/README.md) | Rehearse failover, encrypted recovery and signed DNS changes. Verify [cold Kubernetes recovery with external backends](integrations/availability/ha_controller.md). Use the [managed cache plan](integrations/availability/proxy-promotion.md) for planned switching with private warmed proxies. |
| [Guarded upgrades](integrations/upgrades/README.md) | Plan a signed image update for the HA Helm configuration. Require a recovery receipt and explicit approval. Adopt stock 2.16.0 or [migrate from five supported stock 2.15 releases](integrations/upgrades/migration.md) with optional standby reads during the write pause. |
| [Performance rehearsals](integrations/regression/README.md) | Measure catalog growth, large image transfers and failover through a load balancer on disposable Linux guests. |

These are independent implementations. Some functions run as companion
services, client tools or deployment policies. No managed service or support
agreement is included.

## Choose a rollout order

**Upgrading an existing installation from cp.14 or earlier** requires checking
the enabled features before changing images.

* Pause event producers and [drain the old bridge](integrations/events/README.md#upgrade-and-rollback)
  under its original configuration. The new bridge refuses an unidentified backlog.
* Stop scheduled model imports and [replace the old profiles](features/model-sync/README.md#upgrade-existing-profiles).
  Review the exact selected files before approving new schedules. SFTP profiles
  keep their existing fingerprints.
* [Prove access to a restored private repository](integrations/availability/capture.md#prove-private-access-before-an-upgrade)
  and review the [feature profile](integrations/availability/feature-profile.md)
  for all replicas. A successful database restore alone cannot authorize an upgrade.
  For schema changes, check the [stock migration guide](integrations/upgrades/migration.md)
  or the [signed 2.15.5-cp.12 source profiles](integrations/upgrades/custom-migration.md).

Upgrade **all** Core replicas before enrolling proxy projects or enabling
direct SAML. Older Core versions do not enforce the new proxy policy.
Coordinate Portal and Core updates for [transfers](features/transfers/README.md).
API clients now need the reviewed `profileFingerprint` when starting or
scheduling a job. Refresh the preview after a configuration change.

1. **Inspect first.** Enable reporting on a disposable registry with a scanner.
   Check a known finding and an unscanned image. The dashboard reads Harbor's
   existing results. Release image scans run independently in GitHub Actions.
2. **Test access and storage.** Start with empty private projects and disposable
   accounts. Check both allowed and denied access. Enabling organizations
   installs PostgreSQL triggers that remain in place when the API is disabled.
   Review the organization rollback procedure before assigning any projects.
3. **Rehearse recovery before updates.** Use a separate restore target and
   isolated DNS. The HA tools require operator-provided infrastructure. A
   planned switch needs both administrative endpoints. A pre-approved
   source-loss plan requires independent proof of fencing and replication.
   Automatic
   rollback covers compatible image-only updates on the same upstream version
   and chart. It cannot undo data migrations.

## Enable administration

After verifying the release, set `HARBOR_FEATURE_MANAGEMENT=true` on every
Core replica and `administration` to true in the [Portal flags](portal/README.md).
Sign in as a system administrator and open **Registry tools**. Read the
[control settings and rollback guide](features/administration/README.md)
before changing permissions. [Jobservice profiles](features/transfers/README.md)
let administrators run, schedule and cancel transfers without entering
credentials in the browser.

## Try a release

1. Start with a disposable Harbor installation. Download the release inventory
   and bundle. Follow the [verification guide](signing/README.md) using an
   independently trusted public key. Check the upstream version and commit.
2. Use GHCR or the downloadable OCI archives on the release page. Set each selected
   image by its signed index digest. For example, get the Core reference with
   `jq -r '.images.core | "\(.image)@\(.digest)"' release.json`.
   Use the same release for every customized component.
3. Start with extension settings unset. Check login, push, pull and job execution.
   Follow the relevant guide, mount configuration read-only on every replica
   and roll out one feature at a time. Keep secrets out of the repository.
   Test both permitted and denied requests before moving to production.
4. Keep previous image references and configuration for rollback. Follow each
   feature's rollback instructions before removing a control that enforces
   access or protects data.

[Workload identity](features/workload-identity/README.md) is built into
`ghcr.io/coderpunch/harbor-core`. The separate image has been retired.
If you used a `wi.1` or `wi.2` build, switch to the signed Core image for
your Harbor version and keep your existing `HARBOR_WORKLOAD_IDENTITY_CONFIG`
mount on every Core replica.

## Build and verify

The [image workflow](.github/workflows/image.yml) tests pull requests. On
main it publishes the tested archives, signs each index, its SLSA provenance
and SPDX SBOM, then publishes the signed inventory. A tag such as
`v2.16.0-cp.11` identifies the upstream release and workflow run. A full rerun
appends the attempt number. A [daily scan](.github/workflows/scan.yml)
checks the latest signed release on each [supported line](SECURITY.md)
at 03:23 UTC and retains reports for 30 days.
The [regression checks](integrations/regression/README.md) run disposable
Harbor instances before publication. High and Critical findings, incomplete
scans and failed tests block the release. Failed runs trigger Telegram alerts.
A [weekly rehearsal](.github/workflows/rehearsal.yml) tests concurrent
pushes and pulls, Core failover across two Linux guests and recovery
of the current signed release on isolated services.
No workflow deploys to a cluster.

Run `scripts/test-integrations.sh` with Go, Python 3.11+, PyYAML, Helm,
Node.js, OpenSSL and Bash. For a local Core build, use Buildx, an amd64
Docker engine, Skopeo and jq.

```sh
docker buildx build --target core --platform linux/amd64,linux/arm64 \
  --provenance=mode=max --sbom=true --metadata-file metadata.json \
  --output type=oci,dest=image.tar .
scripts/verify-image.sh image.tar "$(jq -r '."containerimage.digest"' metadata.json)" core
```

Core and Jobservice are rebuilt from the same patched source tree. The [minimal runtimes](runtime/README.md) use UID 10000, the original
Harbor executable paths and a static launcher for certificate mounts and
health checks. These two images and the event bridge contain no shell.
The [Portal](portal/README.md) rebuilds Angular and Swagger UI from the
same source commit, applies pinned dependency changes and serves the result
through a slim nginx runtime.
Both server binaries use [Distribution v3](features/upstream-distribution/README.md).
The build checks the linked modules on both architectures.

## Add a feature

1. Create `features/<name>/`. Document the behavior, opt-in configuration
   and rollback in its README. Keep new features disabled by default.
2. Put new Go files and their tests under `overlay/`, mirroring Harbor's
   `src/` tree. Keep changes to upstream files in numbered `.patch` files
   in the feature directory. The builder applies patches by feature name
   and then filename in byte order, checking each against the current tree.
3. Provide `test.sh` in the feature directory. It runs from Harbor's `src/`
   after all features are applied. Pass its arguments to `go test` to keep
   the common build flags. Run only isolated tests. Some upstream test
   entrypoints migrate a database.
4. For image-level checks add `smoke.sh`. It runs from this repository's
   root with the local image name and a temporary directory as arguments.
   See the [workload identity checks](features/workload-identity/smoke.sh).
5. Verify the complete build. Features share one release and one upstream
   source tree. Test any interaction between extensions that affect the
   same request path.

## Upgrade Harbor

[Renovate](renovate.json) groups the [source tag and commit](scripts/prepare.sh)
with the official [Core and Jobservice](Dockerfile) and [Portal](portal/Dockerfile)
image pins. The builder verifies matching versions, the source commit and
Harbor's VERSION file. Review upstream changes, refresh affected patches and
test against the matching Helm chart before merging. Review the
[security support list and backport procedure](SECURITY.md) on minor upgrades.
