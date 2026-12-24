# Enterprise sign-in and tenant access

For direct SAML in Harbor's database authentication mode, use the
[native SAML guide](../../features/web-saml/README.md). It covers
existing mapped users, group claims and browser sessions. The broker
and OIDC reconciliation procedure below is a separate deployment option.

Use an external Keycloak broker to sign people into Harbor with OIDC. The
[realm and broker guide](brokers/README.md) covers SAML, GitHub, GitLab,
Microsoft Entra ID and LDAP or Active Directory. Harbor receives a single
issuer and a flat list of approved group names. Keycloak administrators
configure each upstream connection and its membership rules separately.

The [reconciler](reconcile.py) is a standalone operator tool for Harbor
2.16. It uses the [Harbor v2.0 API](https://github.com/goharbor/harbor/blob/v2.16.0/api/v2.0/swagger.yaml).
No process starts in Core. Installing an image or importing the sample
realm leaves this integration inactive. Use Python 3.11 or later on a
trusted operator host with network access to Harbor and the issuer.
There are no Python package dependencies.

## Before enabling SSO

1. Use an isolated Harbor installation first. Keep a working local Harbor
   administrator credential and take a recovery backup. Harbor permits
   [switching from database authentication to OIDC](https://goharbor.io/docs/2.14.0/administration/configure-authentication/oidc-auth/)
   only before adding local users. Confirm that the external URL of Harbor
   matches its browser origin. Arrange trusted CA certificates in Core
   and on the operator host.
2. Follow the [Keycloak setup](brokers/README.md). Restrict access to the
   Harbor client in the broker. A group filter selects imported groups
   but does **not** limit who may log in. Keep group names unique across
   the realm. Require a verified email address and a stable, unique
   `preferred_username` for each user.
3. Copy [policy.example.json](policy.example.json) outside this checkout.
   Replace both hosts, the issuer path, client ID and project mappings.
   Protect changes to this policy as access grants. Supply credentials
   only to trusted jobs, never to a pull request from an untrusted source.
4. Have a secret manager mount a JSON file at
   `/run/secrets/harbor-access.json` with the following five fields.
   Set the first three independently of the policy. The tool checks all
   three before it sends any credentials. The last two fields hold Harbor
   API credentials. Use mode 0400 or 0600 for each secret file.

```json
{
  "harbor": "https://registry.example.org",
  "issuer": "https://login.example.org/realms/harbor",
  "client_id": "harbor",
  "username": "<Harbor API user>",
  "password": "<Harbor API credential>"
}
```

Use a separate setup credential for the one-time configuration change.
For normal reconciliation grant only configuration read, user group read,
project read, member list/create/update and quota list/update where
supported. Member deletion is needed only for an explicit removal. Quotas
and configuration are system-level resources. If your Harbor installation
requires a system administrator, run the command from an attended
administrative session. Do not distribute that credential to tenants.

## Configure the issuer once

Run from `integrations/access`. The `validate` command works offline. The
`plan` command uses GET requests only. The optional `--ca-file` argument
takes a trusted PEM bundle for both Harbor and the discovery endpoint.
The client requires HTTPS, verifies certificates and refuses redirects.

```sh
policy=/etc/harbor/access.json
credential=/run/secrets/harbor-access.json
python3 -I -B reconcile.py validate "$policy"
python3 -I -B reconcile.py plan "$policy" --credentials "$credential" --bootstrap-oidc
```

The bootstrap plan checks Harbor's authentication mode and the issuer's
discovery metadata. It accepts a switch only from editable `db_auth`.
Review the following global settings and mount the Keycloak client
secret as plain text at `/run/secrets/harbor-oidc` for the apply command.

| Setting | Value |
| --- | --- |
| Provider | Enterprise SSO, exact policy issuer and client ID, certificate verification enabled |
| Callback | `https://<external-harbor-host>/c/oidc/callback` |
| Scopes | `openid,profile,email,groups` |
| Automatic onboarding | Enabled with `preferred_username` |
| Group claim | `groups` |
| Group filter | `^harbor-[a-z][a-z0-9]*(-[a-z0-9]+)+$` |
| OIDC system administrator group | Empty |
| Who can create projects | Administrators only |

```sh
python3 -I -B reconcile.py apply "$policy" --credentials "$credential" \
  --bootstrap-oidc --client-secret-file /run/secrets/harbor-oidc
```

Bootstrap changes only `/configurations`. An existing OIDC installation
with matching access settings needs no write. Other modes, mismatched
settings and a locked database mode fail closed. An operator can align
an existing OIDC installation manually. Harbor hides the client secret
on reads. Rotate it through the broker and Harbor configuration together.
Bootstrap neither compares nor rotates a hidden secret. Validate browser
sign-in using a separate session before relying on it.

## Apply project access and storage limits

Create each named **private** project in Harbor first. Switch to the
regular reconciliation credential. Run the next commands without the
bootstrap flag or the OIDC client secret.

```sh
python3 -I -B reconcile.py plan "$policy" --credentials "$credential"
# Review each grant, removal and old/new quota in bytes.
python3 -I -B reconcile.py apply "$policy" --credentials "$credential"
python3 -I -B reconcile.py plan "$policy" --credentials "$credential"
```

The final plan should show zero changes. For repeat operation, invoke the
same apply command from a single trusted scheduler. Serialize writers.
Each invocation validates all projects before the first mutation, checks
each pending project again before applying and reads its state afterward.
Harbor's separate REST writes are not atomic. If another writer interferes
or a request fails, inspect the actual state and run plan again. The tool
does not automatically retry a write with an uncertain result.

- A tenant is a lowercase alphanumeric slug starting with a letter, 2–31
  characters. The tenant `acme` owns names such as `acme-apps` and group
  names such as `harbor-acme-read`. Suffixes use lowercase alphanumeric
  segments separated by hyphens. The tool checks these prefixes locally.
  Harbor projects provide the actual permission boundary. No additional
  tenant object or isolation of system-wide services is created.
- A group maps to `limited-guest`, `guest`, `developer` or `maintainer`.
  The `project-admin` role requires `--allow-project-admin` on each
  invocation. Only explicit OIDC group memberships are managed. The tool
  checks existing group identities through `/usergroups/{id}` before
  updating or removing them. It leaves individual users and unlisted
  groups alone. Set a role to `absent` and apply before removing the line
  from the policy. Removal deletes only the particular project membership.
- A group can have different roles on different projects. Users can
  inherit additional permissions through other memberships. This tool
  does not synchronize users, interpret upstream role claims, implement
  SCIM, or revoke existing tokens.
- `storage_gib` is an integer from 1 to 1,048,576, inclusive. The reconciler
  resolves the existing [project quota](https://goharbor.io/docs/2.14.0/administration/configure-project-quotas/)
  by project ID, checks its reference and refuses limits below current
  usage. It manages storage only. A previous value of `-1` means unlimited.
  No storage, repositories, projects or artifacts are deleted.

## Check and roll back

Run `./test.sh` with Python and OpenSSL. The isolated tests cover the
sample realm, tenancy, pagination, idempotence, role updates and removals,
quota guards, drift, OIDC bootstrapping and certificate verification on a
loopback HTTPS server. They do not contact a real issuer or Harbor.

For a real local sign-in, run the [isolated acceptance test](acceptance/README.md).
It starts Keycloak, Harbor Core, PostgreSQL and Redis on loopback, then
checks signed registry grants, automatic token refresh, quota changes and
role revocation. Use a disposable environment with no outside credentials.

In staging, check a reader pull, denied reader push, allowed developer
push, cross-project denial and withdrawal of a grant on fresh sign-in.
Inspect the project's storage limit in Harbor. Keep credentials, ID tokens
and generated CLI secrets out of logs.

For rollback, stop any scheduler. Reapply the previous policy with
`absent` for newly added groups and restore previous limits. Restore an
unlimited quota or an exceptional limit through the Harbor admin UI.
Use the recovery admin session to disable a broken sign-in path. Once
users have onboarded, changing the authentication mode back can require
restoring the pre-change backup. Review the impact on newer registry
state before restoring. Disabling the broker client alone does not remove
project grants or end existing sessions.
