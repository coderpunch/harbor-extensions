# Runtime scanner and pull-policy trial

Use the [disposable regression environment](../README.md) with the Harbor
2.16 candidate archives on a clean Linux amd64 host. Run from the repository
root. The first two scripts need the network for dependencies. Allow several
GiB of free disk for the Trivy database and binaries.

```bash
set -euo pipefail
trial=$(mktemp -d)
scripts/prepare-regression.sh "$trial"
integrations/regression/scanner/prepare.sh "$trial"
scripts/run-regression.sh "$trial" scanner
```

Preparation extracts the pinned Harbor Trivy adapter without starting its
container. It verifies the adapter, Trivy and Cosign binaries and records the
database checksum. The database updates during preparation, so the number of
findings can change. A failed download or scan fails the trial.

The trial runs the candidate Core and Jobservice with Distribution, PostgreSQL,
Redis and the adapter in a fresh loopback-only network namespace. The
registry, users, certificates and signing key are temporary. The OCI fixtures
contain only package metadata. Trivy reads these files without installing or
executing the packages.

- Two private organizations inherit automatic scanning. Clean test packages
  must have zero findings. Both historical lodash versions must have at least
  one High or Critical finding.
- A guest downloads SPDX SBOMs generated on push and checks each subject
  digest and package version. The other organization's guest is denied.
- Guests pull by tag and digest, then verify the configuration and layer
  bytes. The test checks denial across projects, native severity enforcement,
  the additional manifest policy, a missing scan and a scan that expired
  under a one-second policy.
- Cosign signs and verifies a clean digest locally. Harbor's native signature
  requirement then allows the signed image and blocks a second clean image
  without a signature. Harbor checks signature presence. The independent
  Cosign verification checks the test key.
- A manual rescan must produce a new report. Organization-scoped coverage
  and findings exports must select the same reports as the assessment API
  and exclude the other organization's findings. The dashboard's freshness
  threshold is independent of the project's shorter pull limit.

This checks single-platform container manifests and the disposable scanner
registration. Production scanner configuration, admission-controller trust,
language package proxy content and candidate-image release scanning are
separate checks.
