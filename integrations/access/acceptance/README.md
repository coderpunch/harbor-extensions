# Local acceptance test with Keycloak and Harbor Core

This opt-in Linux test starts fresh processes on loopback. It runs the real
Harbor API, Keycloak discovery, authorization code flow, client secret
exchange, PKCE S256, ID token validation, user onboarding and CLI token
refresh. It needs no cluster, production endpoint, organization account or
real credential.

## Local prerequisites

Use a dedicated non-root account on a disposable Linux machine with
`/proc` mounted. Run in an environment with no production credentials or
external network access. Provide the following local dependencies.

- A trusted Harbor Core executable built for this machine and the matching
  `make/migrations/postgresql` directory from the same Harbor sources.
- An unpacked, unmodified Keycloak 26.8.4 distribution with an executable
  `bin/kc.sh` and OpenJDK 21. The script copies the distribution into
  temporary storage and starts the copy.
- PostgreSQL 16 tools `initdb`, `postgres` and `pg_ctl`, Redis 7
  `redis-server` and OpenSSL on `PATH`.
- Python 3.11 or later with Requests, PyJWT and cryptography installed in
  the selected system or virtual environment. Use a trusted, up-to-date
  package set. User-site packages are disabled.
- At least 1 GiB of writable temporary storage on an executable filesystem.
  Reserve memory for a JVM with a 512 MiB heap and the supporting services.

Point these paths at your local build. Run from `integrations/access`.

```sh
export JAVA_HOME=/usr/lib/jvm/java-21-openjdk-amd64
export PATH="/usr/lib/postgresql/16/bin:$PATH"
python3 -I -B -u acceptance/run.py \
  --core /opt/test-build/core-amd64 \
  --migrations /opt/test-build/harbor/make/migrations/postgresql \
  --keycloak /opt/test-dependencies/keycloak-26.8.4
```

There is no download step. The test generates a local certificate, database,
keys, passwords, private projects, temporary Keycloak bootstrap administrator
and test user. The realm import enables the disabled sample client only in
the temporary copy and sets a short token lifetime. A local HTTPS proxy
forwards requests to Core over loopback. The script checks listener
addresses for PostgreSQL, Redis, Core and Keycloak. Child processes stop
and the temporary tree is discarded when the test finishes or an assertion
fails. Destroy the disposable environment if the process is forcibly killed.

## What a passing run establishes

1. Keycloak imports the [example realm](../brokers/harbor-realm.json).
   The reconciler configures OIDC, grants the three example group roles
   on a private project, sets the 100 GiB quota and confirms a clean plan.
2. An HTTP form client follows Harbor's sign-in redirect, checks the PKCE
   challenge and submits a test user through the Keycloak login form.
   Harbor completes the callback, onboards the user and supplies their
   CLI secret. No ID token or password is printed.
3. The test validates Harbor's signed registry tokens against the generated
   public key and expected registry audience. A reader receives pull only
   on the assigned project and no rights on a second private project.
4. The Keycloak admin API moves the user from the read group to the write
   group. After the 20-second access token lifetime, the same Harbor CLI
   credential obtains pull and push without another interactive sign-in.
5. The reconciler changes the writer role to guest and lowers the quota to
   75 GiB. A newly issued token has only pull. Removing the project grant
   leaves no access with the CLI credential or after a new login.
6. The [organization API](../../../features/organizations/README.md) grants
   the same OIDC groups access to a separate project. Changes to the
   reconciled project leave the managed grants unchanged. The organization
   API downgrades the role to guest and then removes it. The next exchange
   and a fresh sign-in both confirm revocation.

The test uses a user in the local Keycloak realm. External SAML, Entra,
GitHub, GitLab and LDAP/AD connections still require separate staging tests.
The test checks newly issued registry permissions. Existing bearer tokens
can remain valid until expiration. The test does not start a registry data
plane, transfer layers, fill a quota, run Harbor Portal or measure HA.

The normal [offline tests](../test.sh) do not invoke this acceptance test.
