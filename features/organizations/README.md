# Organizations

A Harbor system administrator can assign private projects to an organization,
set a shared storage budget, define inherited security rules, grant group
access, allow project robots and nominate administrators. A delegated
administrator can redistribute allocations and change access for previously
approved users. Harbor enforces these settings through its native project
membership, quotas and security controls.

## Enable and verify

1. Back up PostgreSQL and test on a disposable installation running matching
   Core and Portal releases. Keep Harbor project quotas enabled and use
   `QUOTA_UPDATE_PROVIDER=db` on all Core replicas. Redis quota updates are
   asynchronous and unsupported here.
2. Set `HARBOR_ORGANIZATIONS=true` on every Core replica. The default is off.
   Startup installs the [schema and enforcement triggers](../../overlay/pkg/cporg/schema.sql)
   in one transaction. Core needs permission to create tables and functions
   in the public schema and install triggers on the listed Harbor tables.
   This uses Harbor's database and does not change its migration version.
3. Enable `"organizations": true` in the [Portal configuration](../../portal/README.md).
   Sign in as a Harbor system administrator. Open **Registry tools → Organizations**.
4. Use two new private projects owned by an active Harbor account with the
   database system administrator flag. Set a storage limit at creation and
   verify that the project quotas exist. For this first test, start with
   hosted projects and just the owner. Review [private proxy caches](#private-proxy-caches)
   before enrolling a project that can read another registry.
5. Record the exact project names and IDs, plus each Harbor username and user
   ID. Create an organization with an administrator and a second user set to
   `none`. Sign in as the delegated administrator, allocate space across the
   projects and grant the second user `guest`. Confirm the resulting quotas in
   Harbor and use fresh registry credentials to verify pull access on both
   projects and denial on an unrelated private project.

## Identity and access

* A project belongs to at most one organization. A user may be explicitly
  approved in several organizations. A role grants the same access to every
  project in its organization. The owner retains existing access.
* System administrators control project assignment, budgets, administrator
  appointments, account approval and removal. Use active, individual,
  non-system accounts for membership. A recycled username cannot inherit
  another user's grant. Remove a user from the roster before deleting the
  Harbor account or making it a system administrator.
* Organization administrators receive Harbor's project administrator role.
  Their directory view contains only organizations they administer. They can
  change non-admin roles among `none`, `limited_guest`, `guest` and
  `developer`. The `none` role retains approval and grants no project access.
  Other users use Harbor's ordinary project views. Robots and registry bearer
  tokens cannot administer organizations.
* Managed projects remain private. Native changes to ownership, membership,
  public visibility, project deletion and quota limits are blocked while
  assigned. Project robots require [explicit approval](#project-robots).
  Use Organizations to edit the controlled settings. The native API returns
  HTTP 409 for a rejected write that trips an organization database guard.
  Check the saved policy and effective settings before retrying. Harbor's
  hidden scan credentials are still supported.
* Organizations share one Harbor instance, user directory, database, object
  store, scanner infrastructure and administrative trust domain. Existing
  system administrators, system robots and service integrations retain their
  own authorizations. Review these separately. Access tokens already issued
  by the registry can remain usable until expiry.

### Private proxy caches

An organization can include both hosted projects and private Harbor proxy
cache projects. Each approved member who can pull from the cache gains access
to the upstream repositories reachable through that project. Use a dedicated
upstream credential with read-only access to the intended repositories.
Verify the registry, TLS trust, Harbor repository filter and existing cached
content before granting access. A filter does not isolate unrelated projects
that use the same upstream credential.

1. Upgrade **every Core replica** and the Portal before enrolling a cache.
   Confirm `proxy_supported: true` on `GET /api/cp/v1/organizations`.
   Check each proxy project's exact `registry_id` in Harbor. Do not roll
   back to a Core without this feature while caches are assigned. An older
   Core lacks the guard on direct responses from upstream.
2. As a system administrator, add the project under **Organizations** with
   its existing registry ID and quota. For the [API](#api-and-audit), use a
   project entry like the following. Omit `proxy_registry_id` on hosted
   projects.

   ```json
   {"project_id": 12, "name": "cache", "quota_gib": 20, "proxy_registry_id": 5}
   ```

3. Confirm a reader can pull an allowed image through the cache, cannot
   push and cannot access unrelated private projects. Verify that the
   cached artifact appears in the project and uses its quota. The quota
   covers storage accounted for by Harbor. It does not limit traffic to
   the upstream service, which may respond before cache writes complete.
   Project robot creation requires the [same opt-in](#project-robots) as
   hosted projects.
4. If the project requires a Cosign or Notation signature or blocks
   vulnerable images, warm the required artifacts and verify their local
   signatures and scan results **before** applying the rule. Managed caches
   with those requirements only serve local content. A cache miss can
   return HTTP 404 even if the image exists upstream. A local manifest
   rejected by policy returns HTTP 412. Automatic scans or SBOM generation
   alone do not enable this restriction. See the [native exceptions](#inherited-project-policy).

An absent or mismatched registry ID on initial enrollment, an unknown
registry or an invalid repository filter returns HTTP 409. Omitting the ID
on an existing project preserves its binding. No delegate can retarget
a cache. While a cache is managed, the registry URL, type, TLS verification
mode, CA certificate, project registry ID, repository pattern and filter
kind stay fixed. The endpoint settings apply to **all** projects sharing
the same registry. System administrators can still refresh health and rotate
credentials. Recheck access after any credential change.

The SQL guards protect `public.cp_org_proxies_v1` and the reserved
`cp_org_proxy_registry_id` project metadata entry. The proxy middleware
uses this entry even after the organization API is disabled. To change an
endpoint or its trust settings, isolate users, release every affected cache,
verify that no managed cache references the endpoint, review the new settings
and cached data, then enroll the caches again. Release clears the managed
marker and restores inherited settings. It does not purge cached artifacts.

### Group access

Complete the upgrade on every Core replica before using groups or project
robots. Check that `GET /api/cp/v1/organizations` returns
`principals_supported: true`. These settings are optional. Only system
administrators can change them. A delegate can view them and submit an
unchanged value or omit either setting when redistributing storage.

1. Register the group in Harbor and verify its provider, name, ID and
   membership. For LDAP, verify the distinguished name too. Use Harbor's
   user group API to look up the existing ID. The organization API never
   creates a directory group or changes its membership.
2. In **Registry tools → Organizations**, add the group to the organization.
   Assign `limited_guest`, `guest` or `developer`. These grants apply to
   **all current and future projects** in the organization. Only individual
   accounts can administer an organization. A group with `none` stays on the
   roster without a project grant. A person can still have access through
   other memberships.
3. For API use, add a `groups` array to the organization in a
   [save request](#api-and-audit). Use `group_type` 1 for LDAP, 2 for HTTP
   authentication proxy or 3 for OIDC. Each ID and exact name must be unique
   in the roster and match the same Harbor identity. For example, to approve
   the existing OIDC group with ID 21, include the following field.

   ```json
   {
     "groups": [
       {"group_id": 21, "group_name": "north-reviewers", "group_type": 3, "role": "guest"}
     ]
   }
   ```

4. Confirm the native group grants in each project's Members view. Test
   effective access as a group member and as a user outside the group.
   Changing the provider's membership may require a token refresh or a
   fresh sign-in. Issued registry tokens can outlive a role change.

Omitting `groups` preserves the current roster. Supplying an array replaces
it. Sending `"groups": []` removes all managed group grants. A project with
an existing native group grant can join only if the organization supplies
that exact group and role. On adoption the organization takes control of the
grant, including its removal at release. Other non-owner memberships still
prevent adoption. Do not configure the
[separate access reconciler](../../integrations/access/README.md)
to manage the same projects.

The database guards protect the group ID, type, name and LDAP distinguished
name on every roster, including inactive entries. Remove the group from
every organization before renaming or deleting it. Plan for the resulting
loss of grants. Preserve the upstream identity provider's trust boundaries
when changing authentication settings.

### Project robots

Each project starts with robot management blocked. Only a system administrator
can select **Allow project robots** on that project or add
`"allow_project_robots": true` to its entry in `projects`. The setting
applies to **every visible project robot** in the selected project. Inspect
all existing robot permissions, owners and credentials before adoption.
Omitting the setting preserves a continuing project's approval. A newly
assigned project with visible robots requires an explicit opt-in.

Harbor's native robot permissions determine who can create, update, disable
and delete project robots after opt-in. This includes delegates with native
project administrator rights. A robot credential can remain valid after
its creator loses access. Use a small permission set, expiration and
[workload identity](../workload-identity/README.md) where appropriate.
No credentials pass through the organization API. Hidden scanner accounts
continue to work independently. Existing system robot grants remain separate.

Before disabling robot management, releasing the project or deleting the
organization, remove its visible project robots through Harbor, including
disabled and expired accounts. Check dependent jobs first and revoke any
associated workload bindings. A conflicting edit returns HTTP 409 and
leaves the previous assignments intact. To turn off the option for a
continuing project, send `"allow_project_robots": false`.

### Returning to an earlier Core

Before reverting to a build without proxy support, isolate cache traffic
and stop new upstream reads. Move each inherited requirement to an
independent enforcement point, release the proxy projects through
Organizations and check their remaining settings, access grants and quotas.
Confirm protections on the older build before reopening traffic. Database
guards alone cannot make an older Core enforce proxy pull controls.

Clear all group rosters and robot approvals before rolling back to a release
without these fields. Verify the changes and account for revoked access.
Earlier versions can reinstall the previous database guard during startup,
which can block native robot updates. The additional guards and foreign keys
protect against an older editor dropping a live assignment. Keep
`public.cp_org_groups_v1`, `public.cp_org_robots_v1` and
`public.cp_org_proxies_v1` in backups alongside the other organization
tables and project metadata.

## Inherited project policy

Security policy is optional. Existing organizations keep their project
settings when Core is upgraded. Complete the rollout on all replicas before
enabling inheritance. In **Registry tools → Organizations**, a Harbor system
administrator can edit **Inherited project policy**. Organization delegates
can inspect it, adjust allocations and manage approved members. Only a system
administrator can set, change or clear the requirements.

Each enabled requirement applies to all current projects and to projects
added later. Turning off an individual requirement restores the project's
own setting for that control. A project with a stricter active vulnerability
threshold keeps that threshold. For example, a project blocking Medium and
above continues to block Medium under an organization requiring High and
above. A stored severity on a project with pull blocking disabled does not
count as an active rule.

| Organization field | Effect on member projects |
| --- | --- |
| `auto_scan` | Enables Harbor's push-triggered vulnerability scans. |
| `auto_sbom_generation` | Enables SBOM generation on push. Configure a compatible scanner first. |
| `require_cosign` | Enables native `enable_content_trust_cosign`. Harbor checks for a Cosign signature. Verify the trusted signer separately, for example with the [admission policy](../../deploy/policy/README.md). |
| `block_severity` | Enables `prevent_vul` with a minimum blocking threshold. Use `low`, `medium`, `high` or `critical`. The named severity and higher severities are blocked. |

Before enabling these controls, review scanner assignments, the system
default scanner, effective CVE exceptions and signing coverage. Trigger scans
and generate SBOMs for existing images as needed. The push settings apply
to future pushes. Enabling a pull requirement can immediately deny access to
unsigned or unscanned images, including pulls made with existing tokens.
Native Harbor exceptions apply, including handling of non-scannable content,
scanner traffic and effective CVE allowlists. For a separate scan freshness
requirement see the [pull policy](../policy/README.md).

Harbor permits legacy signing clients with push rights to pull unsigned
images while creating the first signature. To disable this exception, set
`CONTENT_TRUST_LEGACY_SIGNER_PULL_ENABLED=false` on every Core replica
after testing your signing workflow.

The database guards protect inherited keys. While scan, SBOM or vulnerability
requirements apply, the project's scanner selection is locked. During
vulnerability blocking, the project's CVE allowlist and choice of local or
system allowlist also stay locked. Existing exceptions remain effective and
system administrators still manage global scanner and allowlist settings.
To replace a project scanner, first review the impact and clear the affected
requirements in Organizations. Restore them after verifying the new scanner.
Do this before deleting a referenced scanner.

### Changing policy through the API

Include this optional `policy` value inside the organization in a
[save request](#api-and-audit). Check `policy_supported` on the directory
response before editing.

```json
{
  "auto_scan": true,
  "auto_sbom_generation": true,
  "require_cosign": true,
  "block_severity": "high"
}
```

Omitting the entire field preserves the current policy. A supplied object
replaces the entire policy. Absent keys, false flags and an empty severity
release the corresponding controls. An explicit `"policy": {}` releases all
controls. A delegate can omit the policy or send its exact current value.
Use a fresh revision for every edit.

### Verification and rollback

1. Record the member projects' metadata. In a disposable registry, enable
   the example requirements. Confirm the native settings and verify a pull
   of an unsigned test image is denied. Check the
   [security report](../reporting/README.md) and confirm that an unrelated
   project remains unchanged.
2. As a delegate, confirm a quota edit preserves the policy. A request
   changing any requirement must return HTTP 403.
3. As a system administrator, clear the policy and compare project metadata
   against the saved baseline. Verify an otherwise authorized pull succeeds.
   Clear inheritance on every organization before reverting to a Core
   release without policy support. Retain independent protections if required.

The database stores the original controlled values, including missing keys
and SQL nulls, in `public.cp_org_policy_v1`. Removing a project, deleting
its organization or clearing rules restores these values and keeps unrelated
updates. A policy mismatch between stored and current values blocks changes
with HTTP 409. Investigate the database, deployment version and change
journal before retrying. Back up the policy table together with the other
organization tables. Disabling the API alone keeps the guards in place.

## Storage and persistence

Storage is allocated in positive whole GiB. The sum of project hard limits
must fit the organization budget. For example, a 100 GiB organization can
allocate 60 and 30 GiB and hold 10 GiB in reserve. A project cannot borrow
idle storage automatically. The minimum new allocation must cover Harbor's
recorded usage. Limits follow Harbor's project accounting, including its
handling of shared blobs. This does not measure physical disk occupancy.

Each organization supports up to 100 projects, 100 individuals and 100 groups. Harbor's
per-project ceiling is 1,048,576 GiB. The organization budget ceiling is
104,857,600 GiB. Saves serialize across Core replicas and briefly lock the
native project, metadata, membership, group, robot, quota and properties tables
against changes. Policy operations also lock the CVE allowlist table. Enrolling or editing an
organization with proxy caches locks the registry table during the change. Reads
continue. Native quota reservations use separate usage rows and optimistic
version checks. Membership changes, quota and policy updates, directory
records and audit entries commit or roll back together.

A system administrator can release a project by removing it from the
organization, or release all its projects by deleting the organization.
Release removes the organization's native grants and leaves projects,
artifacts, the owner's access and the last allocated hard limits intact.
Review quotas manually if a different value is needed after release.

To retire this feature, release all projects first, confirm their native
settings and then disable the Core and Portal flags. Disabling the API alone
preserves existing memberships, quotas, database tables and enforcement
triggers. Re-enable it to manage those assignments again. Retain the shared
database and test the triggers against schema changes before upgrading
Harbor. Keep the database quota provider while any project is managed.

## API and audit

Use Harbor's normal user authentication, CSRF handling and read-only
controls. `GET /api/cp/v1/organizations` returns `system_admin`, `writable`,
`policy_supported`, `principals_supported`, `proxy_supported` and the visible
`organizations`.
Submit a complete organization to the same path with `POST` and
`Content-Type: application/json`.
Names start with a lowercase ASCII letter and contain up to 63 lowercase
letters, digits or hyphens. Use revision `"0"` for creation. The example IDs
are illustrative.

```json
{
  "action": "save",
  "organization": {
    "name": "north",
    "revision": "0",
    "budget_gib": 100,
    "projects": [
      {"project_id": 7, "name": "apps", "quota_gib": 60},
      {"project_id": 8, "name": "tools", "quota_gib": 30}
    ],
    "members": [
      {"user_id": 3, "username": "alice", "role": "admin"},
      {"user_id": 4, "username": "bob", "role": "none"}
    ]
  }
}
```

A successful save returns the refreshed directory. Use the exact revision
string returned for the next edit or deletion. A conflicting revision,
ineligible project or account, or insufficient allocation returns HTTP 409.
Reload and review before retrying. HTTP 403 indicates insufficient privileges
or read-only mode. Malformed changes and over-budget requests return HTTP
400. To delete an organization send only its name and current revision.

```json
{"action":"delete","organization":{"name":"north","revision":"13"}}
```

Each accepted edit records the actor's ID, username, timestamp and before
and after states in `public.cp_org_changes_v1`. These records contain account
and project names. Restrict read access and include them in database backup
and retention planning. Current directory entries reference their latest
revision. Organization changes use this journal independently of Harbor's
ordinary audit feed.

```sql
SELECT created_at, revision, actor_id, actor, organization, action
FROM public.cp_org_changes_v1
ORDER BY revision DESC LIMIT 50;
```

## Verification

Run the feature test script from a prepared Harbor `src` directory. For
database integration run the following as a non-root account with PostgreSQL
16 `initdb` and `pg_ctl` on PATH. The test starts a temporary PostgreSQL
server on a private Unix socket and applies Harbor's upstream migrations.
It accepts no database URL.

```sh
CP_ORG_TEST_POSTGRES=1 go test -count=1 ./pkg/cporg
```

The [packaged regression scenario](../../integrations/regression/tenancy/check.py)
checks registry and group grants, robot lifecycle, quotas, inherited
controls, metadata restoration and [report scope](../reporting/README.md).
It exercises a local upstream registry, validates proxy cache reads, and
verifies separate denials of unsigned and unscanned images. A second Core
replica verifies ongoing enforcement with the Organizations API disabled.
The scheduler fixture accepts cache retention registration without running a
cleanup. A loopback scanner advertises OCI support without running a scan job.

The [Keycloak acceptance trial](../../integrations/access/acceptance/README.md)
checks OIDC group permissions, role changes and revocation against real
Harbor CLI token exchanges in a disposable environment.
