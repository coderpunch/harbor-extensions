# Coderpunch Harbor extensions

We build optional features on top of [upstream Harbor](https://github.com/goharbor/harbor).
One pipeline checks out a pinned Harbor release, applies the extensions,
runs their tests together and publishes only the components we change.

| Component | Image to use |
| --- | --- |
| Core | `ghcr.io/coderpunch/harbor-core` |
| Portal, job service, registry and other services | The official images supplied with the matching Harbor release |

[Workload identity](features/workload-identity/README.md) is the first extension.
It lets GitHub Actions and Kubernetes workloads authenticate with short-lived
OIDC tokens. It stays disabled until configured. The Core image retains
Harbor's entrypoint, health check, migrations and non-root user.

## Choose a release

Use the tag and digest from a successful [publish job](https://github.com/coderpunch/harbor-extensions/actions/workflows/image.yml).
For example, `v2.16.0-cp.3` means upstream Harbor `v2.16.0` with Coderpunch
build 3. All customized components share that version. A full rebuild appends
the run attempt number. Authenticate to GHCR with read access to the private
package and replace only the Core image in the matching Harbor installation.

Earlier [workload identity builds](https://github.com/coderpunch/harbor-extensions/actions/runs/51621835100)
remain at `ghcr.io/coderpunch/harbor-workload-identity`. The last tag on that
path was `v2.16.0-wi.2`. Existing deployments can keep using it. Future Core
releases use the new path and retain the same workload identity configuration.

## Build and verify

Pull requests run the same build and tests as pushes to main. Only a push
to main publishes the tested archive. No cluster deployment runs here.

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  --provenance=mode=max --sbom=true --metadata-file metadata.json \
  --output type=oci,dest=image.tar .
scripts/verify-image.sh image.tar "$(jq -r '."containerimage.digest"' metadata.json)"
```

The local check uses Buildx, an amd64 Docker engine, Skopeo, jq and Bash.
It verifies the platform manifests and the attached unsigned BuildKit
provenance and SPDX SBOMs. It also starts the amd64 binary in help mode with
the extensions disabled and runs each feature's container checks. The
publication job compares the remote image index with the tested archive.
Use an isolated Harbor installation to check registry clients before rollout.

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

[Renovate](renovate.json) groups the source tag and commit in
[the preparation script](scripts/prepare.sh) with the official Core image
tag and digest in the [Dockerfile](Dockerfile). The builder checks that the
two tags match, verifies the checked-out commit and compares Harbor's own
`VERSION` file before applying any patch. Review the upstream changes,
refresh any affected patches and merge after the checks pass. If upstream
artifacts appear at different times, wait for matching pins before merging.
