# Organizations

A Harbor system administrator can assign private projects to an organization,
set a shared storage budget and nominate administrators. A delegated
administrator can redistribute allocations and change access for previously
approved users. Harbor's native project membership and project quotas enforce
the result on ordinary registry operations.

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
   verify that the project quotas exist. Use ordinary projects without
   proxy caches, project robots, groups or members other than the owner.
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
  public visibility, project robot creation, project deletion and quota limits
  are blocked while assigned. Use Organizations to edit the controlled
  settings. A native API may surface a database constraint error for a
  blocked operation. Harbor's hidden scan credentials are still supported.
* Organizations share one Harbor instance, user directory, database, object
  store, scanner infrastructure and administrative trust domain. Existing
  system administrators, system robots and service integrations retain their
  own authorizations. Review these separately. Access tokens already issued
  by the registry can remain usable until expiry.

## Storage and persistence

Storage is allocated in positive whole GiB. The sum of project hard limits
must fit the organization budget. For example, a 100 GiB organization can
allocate 60 and 30 GiB and hold 10 GiB in reserve. A project cannot borrow
idle storage automatically. The minimum new allocation must cover Harbor's
recorded usage. Limits follow Harbor's project accounting, including its
handling of shared blobs. This does not measure physical disk occupancy.

Each organization supports up to 100 projects and 100 members. Harbor's
per-project ceiling is 1,048,576 GiB. The organization budget ceiling is
104,857,600 GiB. Saves serialize across Core replicas and briefly lock the
native project, metadata, membership, robot, quota and properties tables
against changes. Reads continue. Native quota reservations use separate
usage rows and optimistic version checks. Membership changes, quota updates,
directory records and audit entries commit or roll back together.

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
controls. `GET /api/cp/v1/organizations` returns `system_admin`, `writable`
and the visible `organizations`. Submit a complete organization to the same
path with `POST` and `Content-Type: application/json`. Names start with a
lowercase ASCII letter and contain up to 63 lowercase letters, digits or
hyphens. Use revision `"0"` for creation. The example IDs are illustrative.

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
also checks real registry grants, quotas and [report scope](../reporting/README.md).
