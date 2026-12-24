# Coderpunch Harbor extensions · 2.15 security maintenance

This branch, `maintenance/2.15`, is for existing Harbor **2.15.5** sites
using chart **1.19.5**. It carries a security-maintained port of the cp.10
extension set. The [current 2.16 line](https://github.com/coderpunch/harbor-extensions/tree/main)
is developed separately. Check [main’s support list](https://github.com/coderpunch/harbor-extensions/blob/main/maintenance/lines.json)
and verify a signed `v2.15.5-cp.*` inventory before deploying. The default
latest release belongs to main. Never attach these images to a database
already migrated to 2.16. There is no fixed support term or SLA.

### Compatibility

* Use [matching HA values and chart pins](integrations/availability/README.md)
  with the same 2.15.5 release for Core, Portal and Jobservice. Only
  approved upstream static files come from the amd64 images. Core and
  Jobservice are built from source for both amd64 and arm64. Portal uses
  a platform-specific Nginx runtime.
* The branch keeps the 2.15.5 migration history at schema 181. Its CI
  exercises a later schema and cold restore in isolated PostgreSQL.
  The automated 2.16 rollout helper and the migration recipe for stock
  Harbor do not cover an existing customized 2.15 deployment. Rehearse
  with a restored copy before changing its chart or schema.
* The [authentication backport](features/runtime/050-auth-compatibility.patch)
  brings in upstream 2.16.0's robot permission guards and browser origin
  checks. Forward the original Host including port, Origin and Sec-Fetch-Site
  headers. Test sign-in, browser writes and robot access behind your ingress.
* The [runtime backports](features/runtime/060-backports.patch) add cron
  validation and linked-read filter metadata. Repository pattern matching,
  scheduling and the [Distribution v3 port](features/upstream-distribution/README.md)
  are tested against the pinned 2.15.5 source. Existing references to
  historical 2.16 test results describe that line only.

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

## Choose a feature

| Guide | What changes when enabled |
| --- | --- |
| [Feature administration](features/administration/README.md) | Manage branding, package routes, cache freshness, ranked project links, robot bindings and transfer schedules. Review change history. |
| [Organizations](features/organizations/README.md) | Share a storage budget across private projects and delegate quotas and roles. Enforce inherited scanning, SBOM, signature and severity rules. |
| [Security reports](features/reporting/README.md) | Inspect scan coverage, stale results, CVEs and project policy settings. Filter by organization or project and export findings or coverage. |
| [Federated robot accounts](features/workload-identity/README.md) | Exchange workload tokens for scoped registry access. Opt project or system robots into Harbor REST access with native permissions and a password lock. |
| [Linked projects](features/linked-projects/README.md) | Search up to four links deep, honoring permissions and policies along each path. Proxy destinations serve cached content only. Writes stay local. |
| [Package repositories](features/packages/README.md) | Cache npm, PyPI, Maven, Cargo, Nix, Go and Homebrew packages on demand as Harbor OCI artifacts. Proxy signed [Go checksum data](features/packages/sumdb.md). Hosted and external routes support different client operations. |
| [Pull policy](features/policy/README.md) and [admission policy](deploy/policy/README.md) | Check scan freshness, severity and fix availability in Core. Verify signatures, provenance and SBOMs at Kubernetes admission with Kyverno. |
| [Conditional immutability](features/conditional-immutability/README.md) | Protect tags by recent push, last recorded pull or count per repository. |
| [Audit export](features/audit/README.md) | Add client IP and user agent, JSON logs and OTLP export. Keep native audit storage because the bounded export queue can drop records. |
| [PostgreSQL](features/database/README.md) | Export connection pool metrics and use AWS RDS IAM authentication in Core and Jobservice. Check all other database clients before switching credentials. |
| [Job scheduling](features/scheduling/README.md) | Spread periodic work to reduce synchronized starts. |
| [Portal](portal/README.md) | Customize the login screen and theme, save bookmarks and filters, and validate, export or save robot bindings. |
| [SSO and project administration](integrations/access/README.md) | Broker SAML and other identity providers through Keycloak. Reconcile group roles and quotas after reviewing a plan. |
| [Events and search](integrations/events/README.md) | Filter and retry webhook deliveries to HTTPS, Kafka, SQS, Pub/Sub, Splunk HEC and OpenSearch or Elasticsearch. |
| [SFTP replication](features/sftp/README.md) | Export or restore OCI archives using native Jobservice profiles with pinned SSH host keys and digest verification. A [standalone exporter](integrations/sftp/README.md) is also available. |
| [Model sync](features/model-sync/README.md) | Queue or schedule licensed, commit-pinned Hugging Face imports through Jobservice. A [standalone importer](integrations/model-sync/README.md) is also available. |
| [Regional availability](integrations/availability/README.md) | Render HA Helm values, replicate content, restore encrypted backups and switch an RFC 2136 DNS alias after fencing and checking both regions. |
| [Upgrade references](integrations/upgrades/README.md) | Review the 2.16 rollout and stock migration guardrails. Both paths exclude this customized 2.15 source. |

These are independent implementations. Some functions run as companion
services, client tools or deployment policies. No managed service or support
agreement is included.

## Choose a rollout order

1. **Inspect first.** Enable reporting on a disposable registry with a scanner.
   Check a known finding and an unscanned image. The dashboard reads Harbor's
   existing results. Release image scans run independently in GitHub Actions.
2. **Test access and storage.** Start with empty private projects and disposable
   accounts. Check both allowed and denied access. Enabling organizations
   installs PostgreSQL triggers that remain in place when the API is disabled.
   Review the organization rollback procedure before assigning any projects.
3. **Rehearse recovery before updates.** Use a separate restore target and
   isolated DNS. The HA tools require operator-provided infrastructure. A
   regional switch needs both administrative endpoints available. Prepare a
   tested recovery plan for the 2.15 site. Schema changes require a cold restore.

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

The earlier [workload identity image](https://github.com/coderpunch/harbor-extensions/actions/runs/51621835100)
remains at `ghcr.io/coderpunch/harbor-workload-identity:v2.16.0-wi.2`.
Its configuration still works on the new Core path. Earlier builds predate
the signed release inventory.

## Build and verify

The [image workflow](.github/workflows/image.yml) tests pull requests.
After review, a maintainer can request publication of a protected
maintenance commit through main. The workflow signs each index, its SLSA
provenance and SPDX SBOM before publishing the signed inventory. The
`v2.15.5-cp.` prefix is followed by the workflow run number. A full rerun
appends the attempt number. A [daily scan](.github/workflows/scan.yml)
checks the latest signed release on each [supported line](SECURITY.md)
at 03:23 UTC and retains reports for 30 days.
The [regression checks](integrations/regression/README.md) run disposable
Harbor instances before publication. High and Critical findings, incomplete
scans and failed tests block the release. Failed runs trigger Telegram alerts.
A [weekly rehearsal](.github/workflows/rehearsal.yml) tests concurrent
pushes and pulls and recovers the current signed release on isolated services.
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
The Portal serves the official assets through a slim nginx runtime.
Both server binaries use [Distribution v3](features/upstream-distribution/README.md).
The build checks the linked modules on both architectures.

## Develop new features on main

Keep this branch limited to reviewed fixes. Use the following development
steps on main.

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
runtime pins. The builder verifies matching versions, the source commit and
Harbor's VERSION file. Review upstream changes, refresh affected patches and
test against the matching Helm chart before merging. Review the
[security support list and backport procedure](SECURITY.md) on minor upgrades.
