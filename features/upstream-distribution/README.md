# Distribution library in Core and Jobservice

The two server executables use [Distribution v3.1.5](https://github.com/distribution/distribution/releases/tag/v3.1.5)
and `github.com/distribution/reference`. The build also updates
`go-containerregistry` to v0.22.1 to remove its transitive import of the
Distribution v2 challenge parser.

This addresses three findings in the previous images. Upstream lists fixes
for the [pull-through cache realm](https://github.com/distribution/distribution/security/advisories/GHSA-3p65-76g6-3w7r)
and [descriptor cache](https://github.com/distribution/distribution/security/advisories/GHSA-f2g3-hh2r-cwgc)
in v3.1.0 and for [tag deletion](https://github.com/distribution/distribution/security/advisories/GHSA-6pjf-3r9x-m592)
in v3.1.1. The earlier scan identified a dependency version. It did not
establish reachability of the affected server paths.

The upstream source tree shares a Go module with the separate registryctl
program, which still imports v2 storage drivers. The image build compiles
only Core and Jobservice from this tree. It checks both compiled binaries
with `go version -m` and stops if a binary contains a legacy module path
or lacks the pinned v3 dependency. The separate upstream registry and
registryctl images are outside this build. Check them independently when
preparing a deployment.

## Compatibility checks

- Exercise the HTTP Basic and Bearer challenge parser against local registries
  and the Azure and Volcengine client fixtures. Keep the same trusted registry
  endpoints. The parser does not enforce a destination allowlist.
- Read historical Docker schema 1 manifests and retain the wire bytes, canonical
  digest and layer descriptors. Parsing a signature envelope confers no trust.
- Check both Docker manifest lists and OCI image indexes. Keep the original
  bytes when all the referenced objects exist. For partial OCI indexes, keep
  the subject, artifact type, annotations and platform information.
- Pass request cancellation through health checks and keep the existing
  bootstrap retry policy.

Run `scripts/build.sh test` in the prepared builder tree. For an upgrade,
refresh the module checksums and the build guard in `scripts/build.sh`
together. Recheck both architectures and scan the signed image digests.
No feature flag or database change is required for this library update.
