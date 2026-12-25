# OCI-backed package cache

A cache route fills on demand. A client with Harbor project pull rights can
download a supported package through the [package gateway](README.md).
Core fetches missing content from the configured HTTPS source and stores it
in that project's Harbor registry. Cache hits use the same Harbor permission
checks. No separate package manager is required.

## Configuration

Choose a dedicated private project. Start with [cache.json](cache.json),
delete unused entries and replace every example value. This example
selects one npm repository.

```json
{
  "repositories": [
    {
      "storage": "harbor",
      "format": "npm",
      "project": "demo",
      "project_id": 7,
      "url": "https://harbor.example.org/",
      "authorization_file": "/run/secrets/demo-packages",
      "upstream": {
        "url": "https://packages.example.org/npm/",
        "authorization_file": "/run/secrets/npm-read-only",
        "refresh_seconds": 300
      }
    }
  ]
}
```

1. Configure [Harbor storage](README.md#harbor-storage) and give the
   project storage robot pull **and push**. The client endpoint accepts GET
   and HEAD only. Set neither `publish` nor `seed`. Use another project for
   local publications of the same format.
2. Mount the configuration and secret files read-only on every Core replica.
   Set `HARBOR_PACKAGE_REPOSITORIES_CONFIG` to the JSON file's absolute path.
   The top-level repository URL is the public HTTPS Core origin. Core must
   reach its own authenticated distribution endpoints there. Set
   `upstream.url` to a dedicated HTTPS package prefix with a trailing slash.
   Give it a separate read-only Basic or Bearer credential in
   `upstream.authorization_file`, or omit that field for anonymous reads.
   A robot credential must never double as an upstream credential.
3. For npm, PyPI, Cargo or Nix, set `upstream.assets_url` if package
   downloads need a different HTTPS prefix. Include the trailing slash.
   An explicitly configured asset root always gets anonymous GETs, even on
   the same host. Omitting it shares the index root and its authorization.
   Core never sends client credentials to either upstream.
4. Allow egress only to Core and trusted upstream services. Restrict DNS
   and install trusted CAs. Use package-only origins with direct 200
   responses. Redirects, query strings, URL credentials, compressed HTTP
   responses and arbitrary download targets are refused. Private names
   can be disclosed on misses. Route internal namespaces to their own
   repository and prevent public fallback in client configurations.
5. Restart all Core replicas. [Administration](../administration/README.md)
   can disable preconfigured routes or override their refresh intervals.
   Editing origins or credentials still requires a configuration rollout.

Grant pull only to users trusted to read everything available through the
upstream account, including earlier cached content and original index
bytes. Reserve direct OCI push for trusted storage writers. A project member
with direct push access can alter package artifacts outside the gateway.
Enforce client rate limits and project quotas because reads can consume
bandwidth, temporary disk and permanent registry space.

## Supported layouts

Paths below are relative to the configured root. Use a mirror that serves
these layouts without redirection. The gateway rejects an index when any
required entry fails validation. Check older versions too.

| Format | Accepted source | Client behavior and limits |
| --- | --- | --- |
| npm | Install-v1 package metadata with registry-only dependencies, SHA-512 integrity and canonical `name/-/basename-version.tgz` links. Scoped lookup uses one encoded segment. | Core generates Harbor tarball links and checks SRI. The response contains supported resolver fields. No search, audit or account APIs. |
| PyPI | [HTML or JSON simple index](pypi.md) at `simple/<name>/` with SHA-256 for each wheel, `.tar.gz` or `.zip`. On the same root files must live in `packages/` or beside the index. A separate assets base can pin a different file tree. | Core regenerates HTML and JSON with Harbor file links, Python requirements and yanked state. Supports SHA-256-pinned PEP 658/714 metadata sidecars. No root listing or provenance. |
| Cargo | Sparse index entries with checksums and same-registry dependencies. Defaults to `crates/<crate>/<version>/download`. An assets root selects `<crate>/<crate>-<version>.crate` instead. | Core creates an authenticated local `config.json` with a Harbor download endpoint. Upstream API links are ignored. 4 MiB per crate index. |
| Nix | `nix-cache-info`, `<hash>.narinfo` with a relative `nar/<file>` URL, compressed and uncompressed sizes and SHA-256 hashes. 1 MiB metadata limit. | Core rewrites the transport URL and verifies the compressed size and checksum. Configure trusted keys in Nix for signature and decompressed NAR verification. |
| Go | Escaped module paths, `@latest`, `@v/list` and canonical version `.info`, `.mod` and `.zip` objects. An optional [checksum database](sumdb.md) provides signed lookups, tree heads and tiles. | Keep Go checksum verification enabled. No arbitrary revision queries or redirects to blob storage. |
| Maven | Release and timestamped snapshot POM, JAR, WAR, EAR, AAR, ZIP and Gradle module files, detached signatures, metadata XML and common hash sidecars. | Fixed-name SNAPSHOT payloads are rejected. Use an enforced repository mirror, strict checksum policy and client signature verification. |
| Homebrew | Static formula and cask JSON, aggregate JWS, tap migrations, `bottles.json`, conventional bottle archives and [Homebrew Core OCI bottle indexes and blobs](homebrew.md). Metadata can use an `api/` prefix and files a `bottles/` prefix. | Signed bytes stay unchanged. Authenticate every request. Verify signatures and bottle checksums in the client. No Git taps, GHCR token exchange or arbitrary filesystem mounts. Large aggregate indexes can exceed the limit. |

For Go, Maven and Homebrew, Core checks paths and basic payload structure,
including archive magic, and verifies `X-Checksum-Sha256` when supplied.
Native client checks still matter. A checksum from the same service cannot
establish publisher identity. The cache does not execute or scan downloaded
packages. [Signed package review](review.md) can require approvals from a
publisher and a separate reviewer before storing or serving immutable
payloads. Warm hits require current approvals too.

## Refresh and storage

* A request fills a missing object under a per-object Redis lease and
  rechecks storage after acquiring it. Contending clients may get 503 and
  `Retry-After`. The existing four-transfer limit per Core replica applies.
  Fill operations require a writable registry and available quota.
* Payloads use immutable `p-*` tags. On a miss even HEAD and byte-range
  requests fetch and check the whole object before serving. The payload
  limit is 256 MiB. OCI downloads use the exact layer digest and are
  verified before any client bytes are returned. A changed checksum for
  a cached path fails closed. Investigate the upstream before purging.
* Source indexes and small records of their last successful check use
  mutable `m-*` tags. Both records must agree on the exact source digest.
  Keep both in retention policies. A subsequent successful check of an
  unchanged source advances only its freshness record. Metadata has an
  8 MiB limit unless a smaller limit appears above.
* Metadata refreshes on the first access after `refresh_seconds`. The
  default is 300 seconds, with valid overrides from 60 to 86400. Certain
  transient connection failures and HTTP 429, 500, 502, 503 or 504 allow
  validated metadata up to 24 hours old. Responses 401, 403, 404 and 410
  invalidate the previous index. Invalid metadata, TLS certificate failures
  and integrity errors fail the request. A missing payload still needs the
  upstream. Linked downloads require a usable parent index on every read.
* `X-Harbor-Package-Cache` reports `miss`, `hit`, `stale` or `local` for the
  requested object. Local responses include Cargo config and the Go
  checksum database support probe.
  Clients cannot force a refresh or choose the source.
* The cache separates hosted content, projects, formats and source roots.
  Changing the repository URL or either upstream prefix starts a fresh
  namespace. With an authenticated source, rotating either credential also
  starts a fresh namespace. Existing OCI artifacts remain. Disabling a
  route or withdrawing a package upstream cannot revoke direct registry
  access to retained artifacts. Review permissions, retention and garbage
  collection when removing cached material.

## Verify

In an isolated test project, read one supported index and download an actual
payload. Repeat with an empty client cache while the test upstream is down.
Check `X-Harbor-Package-Cache` and Harbor's PACKAGE inventory. Confirm that
an unrelated robot is refused and a failed digest leaves no payload tag.

From a prepared Harbor `src/` tree, the following exercises a local TLS
upstream and a separate local TLS OCI registry. Install npm, pip, Go, Cargo,
Maven with Java, and Nix in the test environment first. Each client uses
fresh local state for the repeat after the source stops. Homebrew coverage
uses HTTP fixtures for API and bottle bytes. The loopback cache client tests
omit Harbor authentication. Separate gateway tests exercise project checks.

```sh
HARBOR_PACKAGE_CLIENT_TESTS=1 HARBOR_PACKAGE_GO_TEST=1 \
  HARBOR_PACKAGE_MAVEN_TEST=1 HARBOR_PACKAGE_CARGO_TEST=1 \
  HARBOR_PACKAGE_NIX_TEST=1 go test -mod=readonly -race -count=1 \
  -run '^TestCache' ./pkg/cppackages
```

A separate isolated Linux check used Homebrew 5.0.0 with a local fixture
formula and portable Ruby. The client ran unprivileged with IP sockets
blocked. Its curl helper used a local Unix socket to reach the fixture.
Two `brew fetch --force --force-bottle local/test/fixture` runs used fresh
client caches, with the source stopped for the second run. Both verified
the same static bottle. A [versioned OCI bottle test](homebrew.md#verify)
also passed with a local Homebrew formula. These checks covered bottle retrieval only. They did
not exercise formula installation, a live signed API or Harbor sign-in.

An isolated Go module check also exercised Harbor's robot middleware with
simulated controller records, the Redis writer lease and a local
Distribution registry. It returned a miss followed by a hit after the
TLS source stopped. Verify production authentication, storage and quota
policies on a disposable deployment before enabling a real route.
