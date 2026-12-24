# Workload identity for Harbor Core

A registry client can present a short-lived, signed identity token as the
Docker password. Harbor uses the token to select a project robot and applies
the robot's current permissions. GitHub Actions, GitLab CI, Kubernetes and
Google Cloud service account examples are in [bindings.json](examples/bindings.json). Any issuer meeting
the same token and public key requirements can be configured.

The feature is off by default. Each Core replica reads a GitOps document
from `HARBOR_WORKLOAD_IDENTITY_CONFIG` once at startup. Protect write access to
the document as permission to delegate registry access. An invalid file stops
Core. The document must be strict JSON, at most 1 MiB. Keep private keys,
passwords and tokens out of it.

## Create a new robot without a password

1. Check that `wi-` does not collide with any existing Basic login. Reserve
   a separate short-name prefix for new federated project robots. To start
   with no mappings, mount this JSON read-only, set the environment variable
   to its absolute path and roll out every Core replica.

   ```json
   {"secretless_prefix":"federated-","bindings":[]}
   ```

2. After the rollout, create a **project** robot through Harbor with a short
   name like `federated-reader`. Grant only the required repository actions.
   Core skips password generation for new visible project robots matching
   the prefix. An empty returned secret is expected. A non-credential lock
   marker in the existing secret field keeps the robot editable while
   preventing password login and secret refresh in this build. System and
   internal robots keep their usual behavior.
3. Copy the appropriate [example binding](examples/bindings.json). Use the
   actual robot ID, full name including the configured Harbor prefix and
   project, exact audience, subject and claim values. Replace all placeholders
   and remove unused bindings. Keep the same `secretless_prefix` for future
   creations. It must be a lowercase robot name prefix ending in a hyphen.
4. Validate the document, commit it to your protected configuration repository
   and roll it out to every replica. Check the configured issuer's key set and
   exercise an allowed pull and a denied operation on an isolated registry.

### Existing robots and upgrades

The prefix affects new creations only. To deny an existing mapped robot's
ordinary password login and refresh, set `"federated_only": true` on a binding.
This guards both the pinned ID and full name. If several bindings target one
robot, any such binding blocks static authentication. Older configurations
default this flag to false and retain existing robot login behavior.

For existing robots this setting does **not** erase a previously stored hash.
Removing the policy or reverting to stock Harbor can restore use of that
password. Prefer a new password-free robot for migration. Rotate and securely
discard the old password before enabling the block, or retire the old account.
On rollback, remove bindings and disable affected robots before changing
images. A stock Harbor administrator can issue a password to an unlocked
account through the standard refresh operation.

## Administrator API and GitOps

Harbor system administrators can inspect configuration and validate changes
from the Portal or call `/api/cp/v1/identity` directly. POST requests require
JSON. Harbor's normal session and cross-origin checks apply.

| Request | Behavior |
| --- | --- |
| GET | Returns `enabled` and the mounted `config` for export, including public CA certificates and claim constraints. |
| POST `{"config":{"secretless_prefix":"federated-","bindings":[]}}` | Parses a proposed document and checks its trust settings offline. A valid document returns `{"valid":true}`. |
| POST `{"username":"wi-k8s-reader"}` | Tests the configured HTTPS key endpoint and returns the number of usable signing keys. Only mounted names can select a remote endpoint. |

The API never saves settings. Validation does not look up robots or issue
credentials. A successful key probe confirms connectivity and key compatibility.
A real sign-in is needed to check issuer claims and project permissions.

## Issue a credential

Use TLS and send a fresh token through standard input. The Docker client can
cache the password. Use a temporary configuration on an isolated runner.

```bash
set -euo pipefail
export DOCKER_CONFIG
DOCKER_CONFIG=$(mktemp -d)
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
docker login harbor.example.org -u wi-k8s-reader --password-stdin < /run/harbor/token
docker pull harbor.example.org/demo/app:tested
```

**Kubernetes.** Mount a [projected ServiceAccount token](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#serviceaccount-token-volume-projection)
with the Harbor audience and `expirationSeconds: 600`. Verify the cluster
issuer and CA. The key endpoint must serve public keys without credentials.
If the Kubernetes API requires authentication for JWKS reads, use a trusted
HTTPS mirror with automatic rotation. Keep API access controls in place.
This authenticates a running workload. Pulling the Pod's own image requires a
kubelet credential provider. Offline verification does not check Pod deletion.

**GitHub Actions.** Grant [OIDC](https://docs.github.com/en/actions/reference/security/oidc)
`id-token: write` only to the trusted publish job. Request the configured
audience and pipe the returned token to `docker login` using the binding name.
Pin repository and owner IDs, event, workflow, ref and the actual subject
format, including immutable IDs where applicable. Protect the workflow and ref.

**GitLab CI.** Request a job-specific [ID token](https://docs.gitlab.com/ci/secrets/id_token_authentication/)
with `id_tokens` and the same audience. Protect the branch, check the actual
project and namespace IDs, and use a job timeout of at most one hour. A
minimal login step for a trusted job with Docker available follows.

```yaml
publish:
  timeout: 10m
  id_tokens:
    HARBOR_JWT:
      aud: https://harbor.example.org
  script:
    - 'printf "%s" "$HARBOR_JWT" | docker login harbor.example.org --username wi-gitlab-publish --password-stdin'
```

**Google Cloud.** Request a [service account ID token](https://docs.cloud.google.com/docs/authentication/token-types#id_tokens)
for the dedicated Harbor audience. Pin the service account's numeric ID in
both `subject` and `claims.azp`. Pass the ID token as the registry password.
An OAuth access token is unsuitable for this exchange.

## Trust boundary

* Once enabled, `wi-` Basic usernames are reserved. Only GET
  `/service/token?service=harbor-registry` accepts them. Recognized failures
  return 401 before password handlers. Harbor's registry bearer flow is
  unchanged.
* Set `issuer` and `jwks_url` explicitly to trusted HTTPS URLs. Token contents
  and browser-supplied documents cannot select fetch destinations. Redirects
  are blocked. Limit Core egress to trusted issuer endpoints. Optional
  `ca_bundle` accepts public PEM CA certificates up to 64 KiB. This replaces
  system roots only for that binding. Use JSON-escaped line breaks.
* Each binding permits a single `signing_algorithm`. Defaults are RS256 with
  an RSA key of at least 2048 bits. ES256 with P-256 is also supported.
  Key sets refresh on signature misses with rate limits and a five-minute
  cache. Rotation and key removal can take time to propagate.
* Require a dedicated Harbor workload audience, distinct from the Portal's
  human OIDC client. The JWT must have one exact audience and the exact
  issuer, subject and configured top-level string claims. Wildcards are not
  supported. Tokens must be currently valid, with `iat` and `exp` at most
  one hour apart. Keep clocks in sync.
* Each exchange reloads permissions and checks the robot ID, name, level,
  status and expiry. Registry tokens expire at the earliest of Harbor's
  limit, workload expiry and robot expiry. Disabling a robot prevents new
  exchanges. Issued tokens are replayable and Harbor allows up to 60 seconds
  of clock skew after their signed expiry.

The [registry integration](010-registry-auth.patch) and [robot lifecycle changes](020-secretless.patch)
are tested by the [exchange suite](../../overlay/pkg/workloadidentity/exchange_test.go)
using a temporary TLS issuer, Harbor's real middleware, access evaluator and
signer, and simulated robot and project storage.
