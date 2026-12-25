# Offline package review

Produce signed decisions for the [Harbor package gateway](../../features/packages/review.md).
An authorized publisher signs a file digest, its Harbor project, the route
origins, format and decoded path. A reviewer checks that statement, inspects
a trusted Trivy report and signs an explicit decision for that exact subject.
Core enforces the configured policy when it receives the evidence. Nothing
here changes a live route or installs a recurring scanner.

## Separate the roles

Use Linux, Python 3.11 or later with `cryptography` installed, and private
directories outside the checkout. Run from a trusted copy of this directory
and replace example paths with the corresponding location on each host.
Use isolated publisher and reviewer accounts. On **each** account generate
only its own key, substituting `reviewer` for `publisher` on the second.

```sh
python3 -I -B review.py keygen --private /private/publisher.pem --public /exchange/publisher.pub
```

The private PKCS#8 key is unencrypted and owner-only. Protect it with the
account's secret store. Distribute the two public values through an
authenticated channel. Pin the publisher public key on the scanner and
reviewer hosts independently of each submission. Configure Core with both
public values and a read-only evidence directory. Keep signing keys, incoming
packages and scanner reports off that volume.

## Sign the exact bytes

Place the file under a private, immutable input tree. The example uses a
hosted npm tarball at `/input/demo/-/demo-1.0.0.tgz`. Use the decoded
relative gateway path, excluding route and `_seed/` prefixes.

```sh
python3 -I -B review.py sign --publisher-key /private/publisher.pem \
  --project-id 7 --project demo --format npm --origin https://harbor.example.org/ \
  --root /input --path demo/-/demo-1.0.0.tgz --submission /exchange/submission.json
```

For hosted routes, copy the configured `url` to `--origin`. For caches,
copy `upstream.url` and, where configured, `upstream.assets_url` to
`--origin` and `--assets-origin` respectively, including trailing slashes.
The publisher must authenticate the source and verify native integrity and
signatures before signing. On a cache this can be a trusted internal mirror
operator. The statement authenticates that operator's assertion about the
source. The tool never downloads packages or authenticates an upstream author
by itself.

Sign one primary artifact, repeating `--path` for its companion files.
The signature on the bundle binds all file statements and any inventory.
Check that companions belong to the same release before accepting it.

| Format | Example primary path | Related inputs |
| --- | --- | --- |
| npm | `demo/-/demo-1.0.0.tgz` | Use the original tarball extracted from the upload envelope. |
| PyPI | `packages/demo/demo-1.0-py3-none-any.whl` | Include any `.metadata` sidecar. |
| Maven | `org/example/demo/1.0/demo-1.0.jar` | Include POM, module, checksum and detached signature files as needed. |
| Cargo | `crates/demo/1.0.0/download` | Use the raw crate archive under its gateway path. |
| Nix | `nar/abc123.nar.xz` | Cache paths include the store hash before the filename. Include related raw `.narinfo` and `nix-cache-info` where gated. |
| Go | `example.org/demo/@v/v1.0.0.zip` | Add the matching `.mod` and `.info` paths. |
| Homebrew | `bottles/demo--1.x86_64_linux.bottle.tar.gz` | For an OCI bottle use its entire blob path, including the SHA-256 digest. |

## Scan a private copy

Run the scanner on a disposable unprivileged worker with no signing keys,
network access or unrelated files. Limit CPU, memory, disk and runtime.
Use the [pinned Trivy installer](../../scripts/install-trivy.sh) on a preparation
host. Supply its binary and a trusted, preloaded, stable cache containing
`db/trivy.db` and `db/metadata.json`. Some nested Java archives also require
a preloaded Java DB. The reviewer must control the scanner, database and
report delivery. Do not accept reports or confirmation digests from publishers.

```sh
python3 -I -B review.py scan --publisher-public /trust/publisher.pub \
  --submission /exchange/submission.json --root /input --policy release-1 \
  --trivy /tools/trivy --cache-dir /scanner/cache --report /reports/scan.json
```

The scanner verifies the publisher signatures and file digests. It runs
Trivy 0.77.0 `rootfs` and `fs` vulnerability scans against the staged contents.
Results can overlap. Counts represent records, including repeated findings.
A scan with findings still writes a report for quarantine. An error, an
unrecognized primary package or an empty inventory cannot grant approval.

* Staging accepts tar archives, ZIP, wheel, JAR, WAR, AAR, Cargo archives and
  plain, XZ, gzip or bzip2 NARs. It rejects tar and ZIP links and special
  files, discards NAR links and never runs package scripts. Other inputs,
  including Brotli and Zstandard NARs, are staged as opaque files.
* Limit a submission to 128 source files, 512 MiB of input, 512 MiB of
  staged files, 20,000 archive entries and a 128 MiB report. Keep the worker
  resource limits in place for archive metadata, nested archives and parsing.
* When detection is incomplete, include a reviewed CycloneDX JSON inventory
  with `--sbom /input/inventory.cdx.json` during **both** signing and scanning.
  Set `metadata.component.hashes` to include one `SHA-256` entry whose
  `content` is the primary file's hexadecimal digest. Supply versioned
  components with supported package URLs. The scanner runs `trivy sbom`
  in addition to both direct scans. A recognized inventory component is
  required when a signed inventory is present.
* Inspect coverage manually. Trivy recognizes selected ecosystems, installed
  packages and dependency manifests. In particular a JAR may need a build
  inventory, a Nix archive may contain opaque executables and an npm manifest
  may omit the resolved dependency tree. An inventory can be incomplete even
  when its signature and digest pass. Treat missing coverage as grounds to
  withhold approval. These checks cannot establish absence of malware.

## Review, publish and withdraw

Inspect `subjects`, `sbom_digest`, `database_updated_at`, `policy` and every
entry under `scans` in the trusted report. Verify the origin, every filename,
the dependencies and the original source evidence. Retain the submission,
input digests, inventory, report and decision history in protected storage.
Use the digest printed by the trusted scanner for `--confirm` after review.
The reviewer key vouches for the report. Core checks its signed digest and
summary without reading the report.

```sh
python3 -I -B review.py decide --publisher-public /trust/publisher.pub \
  --submission /exchange/submission.json --report /reports/scan.json \
  --confirm "sha256:$REVIEWED_REPORT_HEX" --reviewer-key /private/reviewer.pem \
  --policy release-1 --ttl 86400 --max-database-age 172800 \
  --verdict approve --directory /output/evidence
```

* `approve` requires zero HIGH and CRITICAL records and a current database.
  The expiry is measured from scan time. Match the configured policy,
  database cutoff and age limits. Core can stop serving sooner if the
  database becomes stale.
* `quarantine` or `revoke` records a signed denial. To replace a previous
  decision for that digest, add `--replace`. A failed scan or failed approval
  leaves earlier decisions intact. For an immediate hold remove the decision
  from every active projection, or raise the route policy or database cutoff.
* Project only the resulting JSON files where all Core replicas can read
  them. The command writes owner-only files and replaces each independently.
  Apply read access to Core when projecting them. Use an atomic directory
  projection for a group of files. Protect the writer and prevent rollback
  to previously approved snapshots, which remain valid until expiry or
  policy rotation.
* After an advisory change, set `minimum_database_time` to the required
  database update time in Unix seconds and rotate the Core policy, for
  example to `release-2`. Apply the configuration on every replica. Refresh
  the trusted cache and repeat `scan` with `--policy release-2` and a new
  report path. Review again, then use `decide` with that report's digest,
  `--policy release-2`, `--minimum-database-time` and `--replace`. Old reports
  fail the policy match. Recheck the live gateway's denial and acceptance
  before reopening downstream consumption.

## Reproduce the checks

```sh
bash test.sh
PACKAGE_REVIEW_TRIVY=/tools/trivy PACKAGE_REVIEW_CACHE=/scanner/cache bash test.sh
```

The first run uses a stub for scanner output and checks signatures, paths,
decision replacement, unsafe archives and expiry policy. The second adds
real offline scans for all seven formats, a vulnerable lodash metadata
fixture, denied approval, quarantine and an advisory policy rotation followed
by a new scan. These local fixtures exercise the same database across the
policy rotation. They do not test a feed refresh or production deployment.
