# Workload identity for Harbor Core

A registry client can present a short-lived, signed identity token as the
Docker password. Harbor selects a project robot by default. A deployment
can opt in to system robots for workloads that need several projects.
A separate [REST API opt-in](#authenticate-to-the-harbor-rest-api) lets
the same workload present its JWT directly to Harbor's API. Both paths
use the robot's current Harbor permissions. See the
[example bindings](examples/bindings.json) for GitHub Actions, GitLab CI,
Kubernetes and Google Cloud service accounts. Other issuers can use the same
token and public key requirements. The [issuer trust and delegation guide](delegation.md)
covers discovery, offline public keys, inherited rules, nested claims and
project-level management of preauthorized bindings.

The feature is off by default. Each Core replica reads a GitOps document
from `HARBOR_WORKLOAD_IDENTITY_CONFIG` once at startup. Protect write access to
the document as permission to delegate registry and robot API access.
An invalid file stops Core. The document must be strict JSON, at most
1 MiB. Keep private keys, passwords and tokens out of it.

## Create a new project robot without a password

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
   preventing password login and secret refresh in this build. This prefix
   does not apply to system or internal robots.
3. Copy the appropriate [example binding](examples/bindings.json). Use the
   actual robot ID, full name including the configured Harbor prefix and
   project, exact audience, subject and claim values. Replace all placeholders
   and remove unused bindings. Keep the same `secretless_prefix` for future
   creations. It must be a lowercase robot name prefix ending in a hyphen.
4. Validate the document, commit it to your protected configuration repository
   and roll it out to every replica. Check the configured issuer's key set and
   exercise an allowed pull and a denied operation on an isolated registry.

## Opt in to system robots

Keep the default project level for single-project workloads. A system
robot can carry independent grants for several projects. Choose specific
projects in Harbor and grant only the necessary repository actions.
A broad Harbor grant such as **Cover all projects** also applies to
federated exchanges. Federation never creates or widens these permissions.

1. Set `allow_system_robots` to `true` in the mounted policy and roll out
   every Core replica. To create new system robots without passwords,
   reserve a separate short-name prefix with `secretless_system_prefix`.
   An initial policy with no trusted issuers can be as small as

   ```json
   {"allow_system_robots":true,"secretless_system_prefix":"federated-","bindings":[]}
   ```

2. Create a visible **system** robot named `federated-reader`. Confirm the
   returned secret is empty. Internal accounts are excluded. The system and
   project prefixes operate independently and each applies only to new robots.
3. Adapt [the system binding](examples/system-robot.json). Set `level` to
   `system`, `federated_only` to `true`, and pin the real ID and full name
   including Harbor's robot prefix (for example `robot$federated-reader`).
   System names containing `+` are unsupported. Omitting `level` always
   selects a project robot. A level mismatch fails authentication.
4. Install the binding and use the same registry login flow as for a project
   robot. Check a pull on each intended project, denial on an unrelated
   private project and denial of writes wherever pull-only was intended.
   Test disabled and deleted accounts with a fresh exchange.

The registry exchange uses the token endpoint. A Docker login with
no scope grants no repository access. For each requested repository, the
token contains only the requested `pull`, `push` and `delete` actions allowed
by Harbor. The registry token grants no catalog access, internal scanner
privileges or Harbor administrative API access. The system opt-in permits
administrators with live binding access to delegate registry rights for
system robots using any mounted trust policy. Review the trusted issuers
before enabling it.

## Authenticate to the Harbor REST API

Every binding defaults to registry access only. Set `api_access` to `true`
on an approved [project robot binding](examples/api-robot.json) or system
binding to add Harbor REST authentication under `/api/v2.0/`. Both levels
require `federated_only: true` for API access. System bindings also require
the mounted `allow_system_robots` switch and explicit `level: system`.

1. Create a dedicated robot and grant the smallest set of Harbor permissions
   for the task. For the read example below, grant **Read Repository** in
   project `demo`. API operations such as repository updates and system
   audit reads require their own permissions. A system robot can exercise
   its assigned system permissions through the API. It never becomes a
   human system administrator or an internal service account.
2. Set the actual robot ID, full name, issuer, keys, subject and audience.
   Use a dedicated workload audience distinct from the human OIDC client.
   Mount the policy on all Core replicas. A given API issuer and audience
   must use a single key source, signing algorithm, TLS root configuration
   and set of issuer rules.
3. If a live policy is already saved, also update that replacement document
   to include the new binding and retain the password locks. Review both
   configurations before restarting Core. A live administrator can enable
   API authentication only under a trust policy that already has an
   API-enabled binding in the mounted file. A disabled mounted binding
   still defines that trust and reserves its audience.
4. Use the workload's short-lived JWT as a Bearer token or as the Basic
   password with the exact `wi-` username. The Bearer form requires exactly
   one matching enabled API binding. Basic selects the named binding and
   checks every claim. Avoid overlapping bindings. Anyone with a matching
   JWT can select any matching alias. Usernames are public identifiers.

The following read uses a protected, single-line JWT file. It sends the
credential through standard input, with shell tracing disabled. Keep TLS
verification enabled and do not follow redirects.

```bash
set -euo pipefail
set +x
endpoint=https://harbor.example.org/api/v2.0/projects/demo/repositories/app
jwt=$(cat /run/harbor/token)
[[ "$jwt" =~ ^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$ ]]
printf 'Authorization: Bearer %s\n' "$jwt" |
  curl -q --fail --silent --show-error --header @- "$endpoint"
unset jwt
```

Each request uses Harbor's native robot authorization context and reloads
the account, expiry and permissions. Harbor's read-only mode, CSRF rules
and endpoint-specific permission checks still apply. No browser session
or additional bearer credential is issued. Check a permitted read and a
denied read in a separate private project, then disable the binding and
repeat the first request. Invalid credentials return HTTP 401. An authenticated
robot can still receive HTTP 403 for an operation outside its grants.

The registry exchange continues to use Basic authentication. Sending
a workload Bearer token to the exchange or an extension control endpoint
does not confer access through a browser cookie. Unrelated Bearer tokens
on the API can authenticate through Harbor's native OIDC verifier only.
Public endpoints that bypass authentication, such as the ping endpoint,
remain public. Existing human sessions without workload credentials are
unchanged.

To stop API access for a binding, remove `api_access` in the effective
policy and retain the password lock. To suspend both REST and registry
access, disable the binding. In-flight requests retain their security
context. The exchange switch pauses both forms of workload sign-in.
Before rolling back to cp.9, remove the `api_access` field from mounted
and saved documents, including false values. Verify registry-only and
password-lock behavior before reverting Core.

## Existing robots and upgrades

Both prefixes affect new creations only. To deny an existing mapped robot's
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
| GET | Exports the effective `config`, `enabled`, `mounted` and `exchange_disabled`. The config includes public CA certificates and claim constraints. |
| POST `{"config":{"secretless_prefix":"federated-","bindings":[]}}` | Parses a proposed document and checks its trust settings offline. A valid document returns `{"valid":true}`. |
| POST `{"username":"wi-k8s-reader"}` | Checks the configured key source and returns the usable key count. Offline bindings use mounted public keys. |
| POST `{"override":<document>}` | Checks the proposed replacement against the mounted trust policy and all existing robot locks, without saving it. |

Validation does not look up robots or issue credentials. A successful key
probe confirms key compatibility and, for remote sources, connectivity.
A real sign-in is needed to check issuer claims and project permissions.

### Change bindings without a rollout

Set `HARBOR_FEATURE_MANAGEMENT=true` on every Core replica to let Harbor
system administrators save a replacement policy to PostgreSQL. Keep the
mount identical across replicas. The mounted policy supplies defaults and
defines every trusted issuer. An initial file with an empty bindings list
requires a rollout to add the first trusted issuer.

1. Read `GET /api/cp/v1/features` and record its `revision` string. Confirm
   `writable` is true. Export the current policy with `GET /api/cp/v1/identity`.
2. Edit the complete document. Each binding must use the exact issuer,
   key source, issuer claim restrictions, claim mode, CA bundle, signing
   algorithm and audience from a single mounted binding. For REST, the
   matching mounted trust must also allow API access.
   The default algorithm is RS256. Keep `secretless_prefix`,
   `secretless_system_prefix` and `allow_system_robots` unchanged.
   Administrators can change usernames, subjects, claim restrictions and
   robot assignments, so review each access grant.
3. Retain every `federated_only` ID and full name together, including pairs
   added in previous saves. Set `"disabled": true` on a binding to stop
   exchanges through it while preserving the password block. Other bindings
   for the robot still work. Use the **Federated robot sign-in** switch to
   pause all exchanges. This keeps password blocks, secret refresh
   restrictions and password-free robot creation in force.
4. Validate the replacement with the `override` request above. In the Portal,
   choose **Save live bindings**, or POST to `/api/cp/v1/features` with
   `{"action":"bindings","revision":"<revision>","bindings":<document>}`.
   Replace `<document>` with the full JSON object in both requests. On HTTP
   409, reload the current revision and document before reapplying edits.
   Check the effective policy and test the changed credentials.

New requests see the saved policy. In-flight requests keep their snapshot,
and existing registry tokens remain valid until expiry. Core reuses the
mounted key caches and refresh limits across changes. The database policy
replaces the entire bindings list and must remain compatible with the
mounted policy on restart. A conflict prevents startup.

Protect the database and backups like the mounted file. Before switching
off feature management, export the effective policy, preserve pauses and
password blocks in the mounted file, and review the change on every replica.
Losing runtime settings can restore older permissions and previously
blocked passwords.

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

* Once enabled, `wi-` Basic usernames are reserved. The registry accepts
  these only on `GET /service/token?service=harbor-registry`. REST requires
  an explicit opt-in and checks permissions for the requested operation
  under `/api/v2.0/`. Recognized failures return 401 before password
  handlers. Harbor's registry bearer flow is unchanged.
* Set `issuer` explicitly to a trusted HTTPS URL. Configure exactly one
  [public key source](delegation.md#select-one-public-key-source). Token contents
  and browser-supplied documents cannot select fetch destinations. Redirects
  are blocked. Limit Core egress to trusted issuer endpoints. Optional
  `ca_bundle` accepts public PEM CA certificates up to 64 KiB. This replaces
  system roots only for that binding. Use JSON-escaped line breaks.
* Each binding permits a single `signing_algorithm`. Defaults are RS256 with
  an RSA key of at least 2048 bits. ES256 with P-256 is also supported.
  Remote key sets refresh on signature misses with rate limits and a five-minute
  cache. Rotation and key removal can take time to propagate.
* Require a dedicated Harbor workload audience, distinct from the Portal's
  human OIDC client. The JWT must have one exact audience and the exact
  issuer, subject and all [configured claims](delegation.md#set-the-mandatory-rules).
  Wildcards are unsupported. Tokens must be currently valid, with `iat`
  and `exp` at most one hour apart. Keep clocks in sync.
* Each exchange reloads permissions and checks the robot ID, name, level,
  status and expiry. Registry tokens expire at the earliest of Harbor's
  limit, workload expiry and robot expiry. Disabling a robot prevents new
  exchanges. Issued tokens are replayable and Harbor allows up to 60 seconds
  of clock skew after their signed expiry.

The [registry integration](010-registry-auth.patch) and [robot lifecycle changes](020-secretless.patch)
are tested by the [exchange suite](../../overlay/pkg/workloadidentity/exchange_test.go)
using a temporary TLS issuer, Harbor's real middleware, access evaluator and
signer, and simulated robot and project storage.
The [registry regression](../../integrations/regression/registry/README.md)
checks [system robot federation](030-system-robots.patch) and project and
system REST grants with a disposable Core, PostgreSQL, Redis, Distribution
and a local signing issuer.
