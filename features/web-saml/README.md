# Direct SAML browser sign-in

Core can act as a SAML 2.0 service provider for one identity provider (IdP).
It maps a signed persistent NameID to a pre-provisioned Harbor account and
optionally maps IdP groups to existing Harbor HTTP groups. This adds browser
sign-in to `db_auth`. **Local passwords, password recovery and direct project
grants remain active.** Decide whether that fits your authentication policy.
For an existing OIDC deployment, see the [brokered option](../../integrations/access/README.md).

## Configure the service provider

1. Deploy matching Core and Portal versions. Roll out every Core replica
   before enabling sign-in. All replicas need the same authentication
   mode, public HTTPS origin, Redis session store and PostgreSQL database.
   Keep a working local administrator account. Disable public registration
   and check ownership and password recovery for every mapped account.
2. Configure HTTPS for the externally advertised Harbor endpoint. Route
   `/c/` and `/api/` to Core on that host, preserve Host including any
   nonstandard port and keep internal listeners private. Set `origin` to
   the same origin without a trailing slash, path, query or fragment.
   Use HSTS. Exclude the login and callback from caching, request-body
   logging and third-party scripts. Rate-limit login initiation at ingress.
3. Configure the IdP with the following values, replacing the sample origin.

   | Field | Value |
   | --- | --- |
   | Entity ID and metadata URL | `https://harbor.example.org/c/saml/metadata` |
   | Assertion consumer service | `https://harbor.example.org/c/saml/acs` |
   | Request | HTTP-Redirect, unsigned, initiated from Harbor |
   | Response | HTTP-POST with a signed, unencrypted assertion. The response may also be signed. |
   | Signing | RSA key of at least 2,048 bits and SHA-256, SHA-384 or SHA-512 for the signature and digest |
   | NameID | Persistent, unique to this IdP and service provider, never reassigned |
   | Groups | Optional multivalued `groups` attribute, with one simple string per value |

4. Obtain the IdP entity ID, HTTPS redirect endpoint and public signing
   certificate from the IdP administrator through a trusted channel. Verify
   the certificate independently. Mount one current PEM certificate and
   a copy of [example.json](example.json) read-only for Core. Keep the
   IdP private key at the provider. Core uses pinned trust and performs
   no remote metadata discovery.

## Approve accounts and groups

Set `accounts` to the approved associations. Obtain the persistent subject
for this specific client through trusted provisioning. Check the Harbor
user ID and name against the intended person before granting access.
Core rejects unmapped subjects, deleted users, system administrators
and IDs 1 and 2. It never links by display name or email, creates an
account from an assertion or grants system administration. The file accepts
1 to 4,096 accounts. Each subject, numeric ID and username must be unique.

For group-based access, create or select a Harbor HTTP group (`group_type`
2) under `/api/v2.0/usergroups`. Assign its project roles in Harbor. In
`groups` specify its exact numeric ID, Harbor group name and case-sensitive
IdP value, including any leading slash supplied by the IdP. Up to 64
one-to-one mappings are supported. Unmapped values confer no access.
These group IDs apply to the signed-in session. Password logins retain the
account's ordinary Harbor rights. To rely on revocation of a group grant,
remove any independent direct grants for that resource.

## Enable and test

1. Set `HARBOR_SAML_CONFIG=/run/harbor-saml/settings.json` in Core and
   restart all replicas. The variable must name an absolute path. Omit
   it to keep SAML disabled. Invalid trust or malformed configuration
   stops startup when enabled. Core creates `public.cp_saml_requests_v1`
   and `public.cp_saml_sessions_v1` using its existing database connection.
   Ensure the database role can create the tables and their indexes.
2. Check `GET /c/saml/status` at the configured origin. It should return
   `{"enabled":true}`. This confirms the current file, endpoint and auth
   mode. Check individual mappings by signing in. Metadata is available
   from the entity ID URL once enabled.
3. Enable `"saml": true` in the [Portal feature file](../../portal/README.md#add-saml-to-the-sign-in-page).
   Alternatively, navigate directly to `/c/login/saml`. Use a fresh
   browser session, confirm the resulting identity on `/harbor/projects`
   and verify access to an authorized and an unrelated private project.
4. Remove a group from the IdP test user, sign in again and verify the
   previous session and the removed grant no longer work. Check an
   unmapped test identity and logout. The [isolated browser trial](../../integrations/regression/saml/README.md)
   exercises this flow with a disposable IdP.

## Sessions and operations

- Only Harbor-initiated requests are supported. A five-minute request
  uses separate random RelayState and host-only, Secure, HttpOnly
  `SameSite=None` cookie values. The callback consumes the matching shared
  state once. An expired, replayed or superseded request requires a new
  sign-in. Starting a second attempt in the same browser replaces the
  first cookie. Up to 4,096 unexpired requests can be pending.
- The assertion endpoint accepts only the form fields `SAMLResponse` and
  `RelayState`. It checks the signed assertion with [crewjam/saml](https://pkg.go.dev/github.com/crewjam/saml)
  and requires the expected issuer, audience, request ID, recipient,
  persistent identifier, single bearer confirmation and authentication
  statement. Use synchronized clocks. Encoded forms are limited to 512 KiB
  and decoded responses to 256 KiB.
- Harbor issues a fresh Secure, HttpOnly session. Only the latest SAML
  login per account is active. Its absolute lifetime is 15 minutes or
  the IdP's earlier session deadline. The regular Harbor idle timeout
  also applies. IdP membership changes apply on the next login. An
  existing session can retain earlier claims until it expires. Harbor
  logout ends the Harbor session only. Log out at the IdP separately on
  shared devices. Registry CLI authentication is unchanged.
- Core rechecks local account and group identity, mapped permissions,
  configuration and certificate on each SAML session request. Replace
  the read-only mapping files atomically on all replicas. Any policy or
  certificate change invalidates earlier grants while that change is in
  effect. Previously issued sessions can resume if the same policy and
  certificate are restored before expiry. For emergency revocation,
  restrict traffic, remove the mapping everywhere and invalidate the
  affected sessions before restoring access. Rotate the pinned certificate
  in coordination with the IdP. There is no overlap period with two keys.
- Keep sufficient database connections available for session checks.
  Protect the state tables and backup copies as authentication data. When
  recovering from a backup, isolate traffic and clear restored SAML request
  and session state as well as stale Redis sessions before accepting logins.
- To disable, hide the Portal link, unset `HARBOR_SAML_CONFIG` and restart
  all Core replicas. Existing SAML sessions cannot authenticate on older
  binaries or on a disabled replica. The two state tables remain in place.
  Verify local administrator access and disabled status on each replica.

## Local development checks

From the patched Harbor `src` tree with the overlay installed, run
`go test -mod=readonly ./pkg/cpsaml`. For the concurrency and expiry
checks, put PostgreSQL 16 `initdb` and `pg_ctl` on PATH and run
`CP_SAML_TEST_POSTGRES=1 CGO_ENABLED=1 go test -race -mod=readonly ./pkg/cpsaml`
as an unprivileged user. The database test uses a temporary server and a
private Unix socket.
