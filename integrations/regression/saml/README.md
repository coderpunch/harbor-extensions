# Direct SAML sign-in rehearsal

The [trial](check.py) starts Harbor Core, Redis, PostgreSQL and Keycloak on
loopback. Keycloak acts as the SAML identity provider. Core handles the
SAML redirect and assertion directly. No OIDC exchange or external broker
is involved in the login.

Run the `saml` scenario in the [prepared isolated test environment](../README.md#run-the-same-scenarios)
from the repository root.

```bash
scripts/run-regression.sh "$trial" saml
```

For a separate disposable machine, follow the
[Keycloak test prerequisites](../../access/acceptance/README.md#local-prerequisites)
and provide the matching Portal files, Chromium, Node.js and Playwright Core.
Use an unprivileged account in a loopback-only namespace without production
credentials. The test uses the system Python interpreter in isolated mode.

```bash
export CHROMIUM_PATH=/usr/bin/google-chrome
export NODE_PATH="$trial/node_modules"
python3 -I -B -u integrations/regression/saml/check.py \
  --core "$trial/core" --migrations "$trial/migrations" \
  --keycloak "$trial/keycloak" --portal "$trial/portal"
```

## Checks

- A dedicated client in a fresh Keycloak realm receives a SAML HTTP-Redirect
  request. The response contains a persistent NameID, a group attribute,
  a signed response and a signed assertion for the local Harbor audience.
- An unapproved subject is rejected. For this generated identity only, the
  test reads the subject directly from the disposable IdP and updates the
  mounted mapping. In production obtain the mapping from an administrator
  through a trusted provisioning process.
- [Chromium](login.mjs) loads the packaged login screen with the SAML flag
  enabled. Keycloak runs under `localhost` and Core under `127.0.0.1` so the
  browser must send a real cross-site POST. The test checks the browser
  session, private project access and local logout.
- Separate HTTP clients check replay rejection, denial on a second project,
  and access through an HTTP group mapped to the guest role. A fresh login
  after changing the upstream group removes access and invalidates the
  previous session. Withdrawing the mounted account binding revokes the
  active session on its next request.

The fixture generates keys and passwords locally. It passes browser test
credentials through standard input. It exercises local logout only. Test
each deployment's identity provider, certificate rotation, network ingress,
browser policy and existing account mappings before enabling SAML.
