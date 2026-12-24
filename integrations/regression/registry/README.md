# Disposable registry regression test

Run as an unprivileged user on a disposable Linux system with the
[shared service prerequisites](../../access/acceptance/README.md), Python
`bcrypt` and a Distribution 3.1.5 binary named `docker-registry` on PATH.
This check starts no Keycloak or Java process. Keep the system offline
and supply the Core executable and migrations from the same image.

```sh
python3 -I -B -u integrations/regression/registry/check.py \
  --core /opt/test/harbor_core --migrations /opt/test/migrations/postgresql
```

The check starts a fresh database, Redis, Distribution and Core on loopback.
It creates a private project, uploads an OCI image and checks that anonymous
requests cannot fetch either its manifest or layer. A pull-only project robot
must be able to resolve the tag, download the manifest by digest and verify
the bytes of every referenced object. The same robot must fail to start an
upload. Credentials and temporary storage are local to the trial.

A temporary HTTPS issuer signs a workload token for a system robot that has
different grants in two private projects. The test verifies the Harbor
signature, token expiry, a successful pull, scoped uploads and denial in a
third project. It also checks empty secrets on creation, blocking a previously
valid password and secret refresh, and revocation on the next exchange after
permission changes, disablement or deletion. The issuer uses only loopback
and a new in-memory signing key for each run.

The same issuer exercises [REST API federation](../../../features/workload-identity/README.md)
using a system robot and a read-only project robot. Before the binding opts
in, registry credentials must fail on a private repository API request.
Once enabled, Basic and Bearer authentication must honor native permissions.
The trial updates a repository description, verifies the result independently
and checks authorization on a system audit endpoint and across projects.
It rejects expired tokens and incorrect audience, subject or pipeline claims.
With an active administrator cookie, explicit workload credentials must
still use only their own permissions. Reusing the original tokens verifies
live pause, resume, revocation and changes to robot permissions.

The trial also tests OIDC discovery, a direct JWKS endpoint and an offline
issuer with a distinct signing key. A project administrator edits the
subject and claims of an explicitly delegated project robot. The trial
checks nested and array claims, a journal entry, stale edits, forbidden
trust changes and rejection of the other issuer's key. Clearing the
robot's own rules must preserve inherited rules. Disabling the native
account or pausing its binding must prevent the next API request and
registry exchange. Demoting the administrator must revoke editor access.

The disposable fixture pins the private project and delegated robot IDs
in the initial mounted policy. It verifies both IDs against the accounts
it creates before enabling the mapping. Use a fresh test database.

The performance check times 20 warm pulls through the local TLS frontend.
Each pull includes a tag lookup and verification of the configuration and
layer containing 64 KiB of random data. Authentication is outside the timed
section. The 19th fastest sample must be at most 500 ms by default. Set
`HARBOR_TEST_PULL_P95_MS` to a whole number from 1 to 5000 to override the
limit. The sample batch also has a 60-second budget. These limits detect
large slowdowns on a shared runner. They do not measure production throughput,
cross-site latency or concurrent client capacity.
