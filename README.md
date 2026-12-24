# Harbor Core with workload identity

This private build of [Harbor v2.16.0](https://github.com/goharbor/harbor/releases/tag/v2.16.0)
lets a registry client present a short-lived GitHub Actions or Kubernetes token
as its Docker password. Harbor applies the permissions of a dedicated project
robot. Workloads never need that robot's static secret.

Only the Core binary changes. Keep the matching upstream registry, portal,
jobservice, migrations and chart configuration. There are no schema changes
or additional identity services. This is an independent extension.

## Build and verify

Each push to main publishes a private, versioned image to
`ghcr.io/coderpunch/harbor-workload-identity:v2.16.0-wi.<run number>`.
A full rebuild of a run appends the attempt number to avoid reusing a tag.
Use the full tag **and digest** printed by the successful
[image workflow](https://github.com/coderpunch/harbor-workload-identity/actions/workflows/image.yml).
Pull requests run the build checks without publication.

```sh
docker buildx build --platform linux/amd64,linux/arm64 \
  --provenance=mode=max --sbom=true --metadata-file metadata.json \
  --output type=oci,dest=image.tar .
scripts/verify-image.sh image.tar "$(jq -r '."containerimage.digest"' metadata.json)"
```

Docker Buildx, an amd64 Docker engine, Skopeo, jq and Bash are needed for
the complete local check. The builder verifies the upstream tag and commit,
applies [two integration changes](patches/harbor.patch), generates the APIs,
runs Go tests and cross-compiles Core. The exchange test starts a temporary
TLS issuer and uses Harbor's actual middleware, token endpoint, permission
evaluator and signer with simulated robot and project records. It verifies
the signed scope and lifetime and exercises revocation. CI checks both platform
manifests and their BuildKit provenance and SPDX SBOMs, then starts the amd64
binary in help mode with federation disabled, enabled and misconfigured.
The publication job compares the remote index with the tested archive.
These attestations are unsigned. The smoke test does not run a Harbor stack.

## Enable on a test instance

1. Create one dedicated project robot per permission set. Grant only the
   required repository actions. Record its ID and full prefixed name.
   Discard its generated secret securely. Harbor's ordinary robot login
   remains available to anyone with that secret.
2. Copy [examples/bindings.json](examples/bindings.json). Replace the
   example IDs, names, audience, subjects and claims with verified values.
   Remove unused bindings. Treat write access to this file as authority to
   delegate project permissions. Ensure there are no existing logins starting
   with `wi-` before enabling the extension.
3. Replace only the Core image. Mount the JSON read-only on each replica,
   set `HARBOR_WORKLOAD_IDENTITY_CONFIG` to its absolute path and restart Core.
   Provide a trusted CA chain and outbound HTTPS to each configured JWKS URL.
   Configuration is read once at startup. An unreadable or invalid file stops
   Core. Unset the variable and restart to disable the extension.
4. Use TLS to the registry. Supply the exact binding username and send a fresh
   JWT through standard input. Use a temporary Docker configuration on an
   isolated runner, since login can cache the password.

```bash
set -euo pipefail
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d)
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
docker login harbor.example.org -u wi-k8s-reader --password-stdin < /run/harbor/token
docker pull harbor.example.org/demo/app:tested
```

For Kubernetes, mount a [projected ServiceAccount token](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#serviceaccount-token-volume-projection)
with the Harbor audience and `expirationSeconds: 600`. Core needs read access to
the issuer's public JWKS without sending credentials. Validate the issuer and
CA for your cluster. When the API requires authentication for JWKS reads,
use a trusted HTTPS mirror of the public keys that tracks rotation. Keep
the API access controls in place. This example authenticates a client **inside** a running
Pod. A kubelet pulling that Pod's image needs its own credential provider.
Offline verification does not check Pod deletion via TokenReview.

For [GitHub Actions OIDC](https://docs.github.com/en/actions/reference/security/oidc),
grant `id-token: write` only to the trusted publish job, request the configured
audience and pass the returned token to `docker login -u wi-github-publish
--password-stdin`. Match the actual subject format including immutable IDs
where applicable. Pin repository and owner IDs, workflow, event and ref.
Protect the workflow and branch. Never print or commit a token.

## Trust boundary

* Once enabled, all Basic usernames starting with `wi-` are reserved.
  Only GET `/service/token?service=harbor-registry` accepts them. A rejected
  attempt returns 401 without falling through to another login method.
  Harbor's normal registry bearer challenge and token validation stay intact.
* A binding selects a fixed HTTPS key endpoint. Only RS256, the exact issuer,
  one matching audience, the exact subject and all configured top-level string
  claims are accepted. There are no wildcards. The JWT must be unexpired and
  already valid, with `iat` and `exp` at most one hour apart. Keep clocks in sync.
* Key sets refresh on signature misses, with rate limiting and a five-minute
  cache lifetime. Redirects are blocked. A key change can take time to propagate.
* Core reloads the robot and permissions on each exchange. Renamed, replaced,
  disabled, expired, legacy and system robots are refused. The registry token
  expires at the earliest of Harbor's limit, the workload expiry and the robot
  expiry. Disabling the robot prevents new exchanges. Previously issued tokens
  can still be replayed. Harbor's bearer validator allows up to 60 seconds
  of clock skew past the signed expiry.
* Before rollout, verify a permitted pull, a denied action, an unrelated
  project, a disabled robot and an ordinary login on an isolated Harbor stack.
  Roll back by restoring the matching official Core image and removing the
  extension configuration.

## Upstream changes

Renovate configuration proposes dependency changes for review. For a Harbor
release, verify its source, update the runtime tag and digest in `Dockerfile`
and the matching commit in `scripts/prepare.sh`. Review the middleware order
and token creation changes against that release. Run the full build and
registry checks before promotion. No automated deployment is included.
