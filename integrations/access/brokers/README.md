# Use a Keycloak broker for Harbor sign-in

Harbor trusts one OIDC issuer. Keycloak handles the upstream sign-in and
translates approved memberships into local groups. The [realm example](harbor-realm.json)
creates a confidential Harbor client, three empty groups and a group claim.
The client starts disabled. No upstream connections, users, group assignments,
project grants or credentials ship with it.

## Set up a dedicated realm

1. Make a local copy of the JSON and replace `registry.example.org` with
   Harbor's external HTTPS host. Keep the single exact callback path
   `/c/oidc/callback`. Replace the sample group names in both the realm
   and the [Harbor access policy](../README.md) for your projects.
2. In Keycloak 26, use **Create realm** and import that copy into a new
   realm. Alternatively, follow [Keycloak's startup import procedure](https://www.keycloak.org/server/importExport)
   with the filename `harbor-realm.json`. Startup import skips an existing
   realm. For an existing realm, review and create the individual resources
   manually. Overwriting a realm can destroy unrelated accounts and grants.
3. Confirm the realm issuer is `https://login.example.org/realms/harbor`
   with your own login host substituted. Under **Clients → harbor**, keep
   client authentication on and the authorization code flow with PKCE S256.
   Generate a unique client secret in **Credentials**, deliver it to the
   Harbor operator through a secret manager, and keep it out of this JSON.
4. Configure an upstream source below and verify the local group assignments.
   Enable the client only when ready to test. In Harbor use the issuer above,
   client ID `harbor`, scopes `openid,profile,email,groups`, username claim
   `preferred_username` and group claim `groups`. Keep TLS verification on.
   Leave Harbor's system administrator group empty.

The realm requests Keycloak's built-in client scopes at import. Confirm
`basic`, `profile` and `email` are assigned by default and `groups` is optional
on this client. The group mapper includes an array of short names in the
ID token and UserInfo. It can expose all of a user's group names in this
realm to Harbor. Keep these groups flat, dedicated to Harbor and unique
across the realm. A nested group with the same short name would produce
the same claim. Never give users permission to create or rename groups.

## Connect an identity source

For a brokered source, register the exact redirect URI or SAML endpoint
displayed by **Identity providers** in Keycloak with that upstream service.
Harbor's callback belongs only on the Harbor client in Keycloak. Require
proof of ownership when linking existing accounts and enforce your normal
MFA policy. Keep public registration closed. A successful social login
alone does not establish tenant membership.

| Source | Operator steps in Keycloak | Membership rule |
| --- | --- | --- |
| [GitHub](https://www.keycloak.org/docs/latest/server_admin/#_github) or [GitLab](https://www.keycloak.org/docs/latest/server_admin/#gitlab) | Add the corresponding identity provider and register its OAuth app. Store the provider credentials in Keycloak. | Verify organization or team membership separately and assign the approved Keycloak group. Remove it as part of offboarding. This setup does not synchronize teams or GitLab groups. |
| [Microsoft Entra ID](https://www.keycloak.org/docs/latest/server_admin/#_identity_broker_oidc) | Register a single-tenant web application. Add an OpenID Connect provider using discovery at `https://login.microsoftonline.com/<tenant-id>/v2.0/.well-known/openid-configuration`. Validate the tenant-specific issuer and signatures using published keys. | Define application roles in Entra and assign them to approved groups. Map an exact `roles` value such as `harbor.acme.read` to `/harbor-acme-read` with **Advanced Claim to Group**. |
| [SAML 2.0](https://www.keycloak.org/docs/latest/server_admin/#saml-v2-0-identity-providers) | Import trusted IdP metadata into a SAML provider, configure the expected entity ID and enforce signature checks with trusted signing certificates. Register the broker's SP metadata at the IdP. | Use **Advanced Attribute to Group** for an exact signed entitlement such as `urn:example:harbor:acme:read` and select `/harbor-acme-read`. |
| [LDAP or Active Directory](https://www.keycloak.org/docs/latest/server_admin/#_ldap) | Use **User federation → LDAP** with the matching vendor, certificate-verified LDAPS, read-only edit mode, a narrowly scoped bind account and restricted search bases. | Use a [group LDAP mapper](https://www.keycloak.org/docs/latest/server_admin/#_ldap_mappers) confined to a dedicated directory subtree of approved, uniquely named Harbor groups. Use a flat hierarchy and validate membership removal after synchronization. Keep directory-controlled names separate from broker-managed groups. |

For OIDC and SAML, configure [identity provider mappers](https://www.keycloak.org/docs/latest/server_admin/#_mappers)
with regular expressions off and **Sync Mode Override → Force**. Use one
exact mapping per approved entitlement. Do not base grants on email
domains or user-editable profile fields. Restrict who can sign in at the
broker as well as who receives project roles. An authenticated Harbor user
can have access to public projects even with no project membership.

## Verify and revoke

Use Keycloak's [client scope evaluation](https://www.keycloak.org/docs/latest/server_admin/#client_scopes)
for the Harbor client, including the optional `groups` scope. A reader's
generated ID token should contain `"groups": ["harbor-acme-read"]`, a
stable unique username and an email address. Do not paste tokens into logs.
Follow the [Harbor configuration procedure](../README.md), then sign in
through the upstream source. Test an allowed pull, a denied push and
denial on a second private project. Repeat with an unassigned account.

Remove the upstream entitlement and repeat with a fresh broker login.
Directory sync and existing sessions can delay revocation. For immediate
containment remove the relevant Harbor project grant and revoke active
sessions and CLI credentials as appropriate. Disabling the Harbor client
stops new broker sign-ins. Retain a tested local Harbor admin recovery path.

Run `python3 -I -B test.py` here for offline checks on the example.
These validate the JSON settings only. An actual realm import, external
sign-in and membership revocation require your isolated test environment.
