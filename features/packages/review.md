# Review package payloads before publication and download

Core can require a publisher signature and a separate signed review before
admitting **each immutable package object**. This opt-in policy covers
Harbor-hosted uploads, seeding, cache fills and downloads, including warm
cache hits. It also applies to existing objects. Enabling it with an empty
evidence directory blocks all payloads on that route.

## Configure one route

Add a `review` object to the route in [native.json](native.json) or
[cache.json](cache.json). Replace both placeholders with distinct Ed25519
public keys as padded standard base64 of the 32 raw bytes. Keep private keys
off Harbor and separate publisher access from reviewer access.

```json
{
  "review": {
    "directory": "/etc/harbor/package-reviews",
    "publisher_key": "<publisher public key>",
    "reviewer_key": "<reviewer public key>",
    "policy": "release-1",
    "max_age_seconds": 86400,
    "max_database_age_seconds": 172800,
    "minimum_database_time": 0
  }
}
```

Mount the decision directory read-only in each Core replica. Protect its
writer and distribution channel against rollback. A writer could restore an
old, still-valid approval. Only distribute the final decision files to Core.
Keep submissions, full reports and keys in their respective trust domains.

* `policy` identifies an agreed review policy. Use 1–128 ASCII letters,
  digits, periods, underscores or hyphens, beginning with a letter or digit.
  Use separate keys and policy labels across independent trust domains.
* `max_age_seconds` limits the signed interval from review to expiry to at
  most seven days. `max_database_age_seconds` limits the time since Trivy
  database publication to at most 30 days. Both must be positive. The
  optional `minimum_database_time` is a nonnegative Unix timestamp in
  seconds. Synchronize clocks on all systems. A new deployment of the
  same policy still checks these limits at each access.
* Restart every Core replica after configuration changes. Drain replicas
  with the old policy before exposing the route. A malformed policy, missing
  directory at startup, identical keys or `review` on external storage
  prevents startup. Omitting `review` disables enforcement for that route.

## Publish and review

Follow the [offline reviewer guide](../../integrations/package-review/README.md)
for `keygen`, `sign`, `scan` and `decide`. Have the publisher submit the
actual package file and any immutable companion files before publishing.
For a cache, obtain those exact bytes independently from the approved source.
A trusted intake team can sign on its own behalf after checking upstream
identity and native signatures. That signature proves the team's endorsement.
It gives no independent proof of the original author's identity.

Use the numeric project ID, exact project name and format from the repository
configuration. On a hosted route set `--origin` to `url`. On a cache set it
to `upstream.url`. Include `--assets-origin` only for an explicitly configured
`upstream.assets_url`. Match the full HTTPS prefixes including trailing
slashes. The signed path is the decoded **gateway download path** relative
to the project root, without a leading slash, `_seed/` or the internal
cache prefix. Sign the downloaded bytes before HTTP or multipart framing.

| Format | Example path | Companion objects and path details |
| --- | --- | --- |
| npm | `@scope/lib/-/lib-1.2.3.tgz` | Sign the actual npm tarball. |
| PyPI | `packages/fixture/fixture-1.0.tar.gz` | Use the normalized project name. Include cached `.metadata` sidecars when present. |
| Cargo | `crates/fixture/1.2.3/download` | Use the gateway path even if the remote filename ends in `.crate`. |
| Maven | `org/example/demo/1/demo-1.jar` | Include POM, checksum and detached signature files. |
| Go | `example.org/demo/@v/v1.2.3.zip` | Preserve module escapes and include `.mod` and `.info`. |
| Homebrew | `bottles/demo--1.0.0.x86_64_linux.bottle.tar.gz` | For an OCI mirror use the full relative blob path, including `sha256:`. |
| Nix | `nar/<file>.nar.xz` | Include immutable hosted `.narinfo` and seeded `nix-cache-info` objects. For a cached archive use `nar/<store-hash>/<file>.nar.xz`. |

Run Trivy in an isolated scanner with a current trusted database. Inspect
its report for coverage and verify any supplied CycloneDX inventory matches
the actual contents and dependencies. A recognized package alone cannot
demonstrate complete coverage. The supplied review tool counts HIGH and
CRITICAL vulnerability records. Investigate other severities, unsupported
files and missing dependencies under your own policy. Quarantine a package
when evidence is incomplete. A reviewer must explicitly sign the decision.
Core trusts that reviewer to validate the scanner, database, inventory and
report. Core verifies the signed digest reference and policy fields locally.
It does not fetch a report or run a scanner.

## Enforce, withdraw and rescan

1. Distribute the decision files before publishing or allowing downloads.
   A cache miss can still fetch bytes into temporary storage to determine
   their digest. Missing, stale, invalid, quarantined or revoked evidence
   blocks admission before the payload is uploaded. Direct payload requests
   return HTTP 403 on a failed review.
2. Verify a normal download, HEAD and a single byte range. For a cache, test
   a second request on a warm object. For linked reads, a protected route
   skips projects without the same keys and policy or with weaker age or
   database requirements. The selected project needs its own approval.
3. Replace the decision atomically with a signed `quarantine` or `revoke`
   decision, or remove it. Confirm reads fail on every replica. Core reads
   evidence again on each request. Allow for propagation between replicas.
   This cannot retract bytes already delivered, stop a response already
   streaming or delete stored objects. Each file changes independently.
4. After a new advisory, raise `minimum_database_time` to a trusted database
   publication time covering the advisory, or rotate `policy` to invalidate
   every earlier decision. Roll out the configuration, rescan with the new
   database, inspect the report and explicitly issue replacement decisions.
   Rescan before normal expiry too. Schedule this outside Core.

## Scope and evidence format

The gate covers immutable `p-*` payloads. Protocol indices, lookup metadata
and cache stamps under `.meta/` remain available under ordinary authorization.
Examples include npm tags, Cargo yank state, Maven metadata XML, Go lists
and checksum lookups, Homebrew API JSON and cached Nix narinfo. These can
list quarantined versions. Metadata controls resolution, so keep its writers
trusted and continue native client verification. Disable direct fallback
to unreviewed sources.

Direct OCI access, mirrors, local client caches and external package managers
are outside this policy. Isolate package repositories and restrict direct
registry reads and writes at the access boundary. A failed or interrupted
write can leave an unindexed object. Keep Harbor retention, immutability
and project access controls in force.

Each evidence file is a regular JSON file of at most 64 KiB. Its name is
the lowercase SHA-256 hex of these seven UTF-8 fields joined by LF with no
trailing newline, followed by `.json`.

```text
project_id (decimal)
project
format
origin
assets_origin (empty when omitted)
path
digest (sha256:<lowercase hex>)
```

The envelope holds `subject`, `publisher_signature`, `review` and
`reviewer_signature` as standard base64. The publisher signs the exact
subject JSON bytes preceded by `harbor-package-subject-v1\n`. The reviewer
signs the exact review JSON bytes preceded by `harbor-package-review-v1\n`.
The prefixes end with a single LF. The review binds the SHA-256 of the
original subject JSON, the report digest, scanner and version, policy,
finding count and review, expiry and database timestamps. Core accepts
only a current `approve` decision for `trivy` with zero counted findings.
Both signatures must match the configured public keys.

Run the gateway checks from the prepared Harbor `src/` tree.

```sh
go test -count=1 -mod=readonly -run '^TestReview' ./pkg/cppackages
```
