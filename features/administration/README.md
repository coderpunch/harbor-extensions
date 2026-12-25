# Live extension management

System administrators can publish Portal branding, pause federated sign-in,
control individual package routes, tune proxy cache freshness, replace the
project graph, save reviewed robot bindings and manage transfer schedules.
Changes apply to all Core replicas using the same PostgreSQL database.
This feature is off by default.

## Enable the panel

1. Start with matching Core, Jobservice and Portal images on a disposable
   installation. Take a database backup. Confirm the ordinary local Harbor
   administrator login works.
2. Set `HARBOR_FEATURE_MANAGEMENT=true` on every Core replica. The first
   startup creates two tables in the public schema using the existing database
   role. They are separate from Harbor's migration version. Subsequent starts
   need read and update access to `cp_features_v1` and insert access to
   `cp_feature_changes_v1`. Grant `SELECT` on the journal to display history.
   An insert-only role can still save changes. The [bootstrap SQL](../../overlay/pkg/cpadmin/store.go)
   can also be run by a database administrator before startup.
3. Set the optional `HARBOR_PORTAL_DEFAULTS` on Core, for example
   `{"branding":true,"bookmarks":true,"workloadIdentity":true}`. Unset
   defaults are false. Mount the [Portal feature flags](../../portal/README.md)
   with `administration` set to true. Use the same origin for Core and Portal.
4. Configure only the optional modules in use. The [robot policy](../workload-identity/README.md)
   establishes trusted issuers. The [repository configuration](../packages/README.md)
   establishes authorized storage routes. [Transfer profiles](../transfers/README.md)
   specify destinations and approved operations. Mount credentials only in
   the services that consume them.
5. Sign in as system administrator. Open **Registry tools** and **Features**.
   Confirm that a Portal setting persists across a reload and that an ordinary
   user cannot access the panel. Complete the rollout on all replicas before
   editing live permissions. Keep environment variables and mounts consistent.

Portal changes take effect on page reload. Each request to Core, except the
ping health check, obtains a fresh snapshot before authentication. A database
or policy error fails the request. Plan for this extra database read when
sizing the connection pool. The switch for a mounted package route affects
new gateway requests. It does not revoke direct OCI access to its project.
Pausing exchanges leaves static password protections intact. Existing signed
access tokens can remain valid until they expire.

The Controls tab displays deployment settings for system robot federation,
organizations, security reporting, PostgreSQL authentication, pool monitoring,
audit export, immutable tags, vulnerability policy and transfer profiles.
Changes to these settings require a rollout. Credentials, trusted issuers,
repository origins and transfer destinations stay under operator control.

## Publish branding

Use **Features → Branding** to replace the public theme overrides. Only enter
information suitable for signed-out visitors. The fields below are optional.

| Keys | Allowed values |
| --- | --- |
| `name`, `loginTitle`, `introduction` | Plain text of up to 80, 160 and 512 Unicode characters respectively. Omit control characters and surrounding whitespace. |
| `logoLight`, `logoDark`, `faviconLight`, `faviconDark`, `loginImage` | A path under `/images/` of up to 256 ASCII characters. Use letters, digits, underscores and hyphens in directories and filenames. Filenames can also contain dots after the first character. Use a lowercase `.png`, `.svg`, `.jpg`, `.jpeg`, `.webp` or `.ico` extension. |
| `loginBackground`, `headerLight`, `headerDark` | A six-digit hex color with a leading `#`. |

Mount approved images on every [Portal](../../portal/README.md) replica before
referencing them. For instance, `/images/forge.svg` maps to
`/usr/share/nginx/html/images/forge.svg`. The API accepts paths only. Saving
a nonempty theme enables branding. Blank or omitted fields inherit defaults.
A sign-in background color without a sign-in image uses a solid fill.
After a reload, check the login page while signed out and both color modes
while signed in. Turning off branding retains the saved overrides.
**Restore defaults** clears them and keeps the current branding switch.

## Manage package routes

Open **Features → Package routes**. Each entry in `routes` identifies one approved format and project. Its
`enabled` flag is separate from the global `packages` switch. Both must be
on and Harbor must authorize the client. Copy the opaque `key` from a fresh
`GET /features` response when using the API. A changed project ID, storage
type or upstream can produce a new key. Pause the global switch during a
route migration if access must stay suspended until review.

For proxy caches, `defaultRefreshSeconds` gives the mounted value and
`refreshSeconds` gives the effective value. Zero in the response identifies
a route without caching. A freshness change affects later requests without
forcing an immediate fetch. `routeOverrides` counts distinct keys with
saved changes, including retired routes. **Reset route overrides** clears all
individual pauses and cache settings. This may immediately resume client
access if the global switch is on.

## API and audit trail

The endpoints are under `/api/cp/v1`. Keep Harbor's normal authorization,
CSRF and read-only protections enabled. The public `GET /portal` response
contains the three Portal preference booleans and, when branding is enabled
and overrides exist, a `theme` object. `GET /features` requires a Harbor
system administrator. It returns the current revision, feature list, saved
theme, package routes, link graph, public job summaries and change history.
Read the effective federation policy through the separate administrator-only
`GET /identity` endpoint.

Send one JSON action to `POST /features` with the revision returned by the
read. A conflicting save returns HTTP 409. Refresh and review any changes
before submitting again. An accepted write returns the next revision.
Examples below are independent requests with illustrative revision numbers.

```json
{"revision":"1","action":"toggle","key":"bookmarks","enabled":true}
```

```json
{"revision":"2","action":"links","links":{"projects":{"delivery":["approved","shared"]}}}
```

```json
{"revision":"3","action":"schedule","profile":"archive","profileFingerprint":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","schedule":"0 30 2 * * *"}
```

```json
{"revision":"4","action":"theme","theme":{"name":"Forge","logoLight":"/images/forge.svg","headerDark":"#103344"}}
```

| Action | Inputs and effect |
| --- | --- |
| `toggle` | Use `key` and boolean `enabled`. Keys are `branding`, `bookmarks`, `workloadIdentity`, `exchange`, `links` and `packages`. The last three require a configured policy, graph or backend. |
| `theme` | Supply the complete public `theme` object. Use `{}` to reset it. |
| `route` | Supply a listed route `key` and a boolean `enabled`. |
| `refresh` | Supply a listed proxy route `key` and integer `refreshSeconds` from 60 to 86400, or 0 to revert to its mounted value. |
| `resetRoutes` | Send just the action and revision to reset all route overrides, including retired ones. The global switch is unchanged. |
| `links` | Supply the full [graph](../linked-projects/README.md). A nonempty graph enables lookup. An empty `projects` object clears the graph. |
| `bindings` | Supply `bindings` containing a complete [robot policy](../workload-identity/README.md). Existing password locks and mounted issuer restrictions remain in force. |
| `run` and `schedule` | Review the [transfer preview](../transfers/README.md#api-approval) and pass its `profile` name and `profileFingerprint`. For a schedule, also provide six UTC cron fields starting with zero in `schedule`. |
| `cancel` and `stop` | Specify the `profile` name to cancel the last manual job or remove the recurring schedule, even if the profile was removed. Omit the fingerprint. Stop a schedule before replacing it. |
| `repair` | Review [schedule recovery](../transfers/README.md#schedule-recovery), then provide `profile` and the current `schedule_id` as `scheduleID`. This retires a broken schedule and records the change in history. |

Each successful write records an increasing revision, actor, operation,
target and time in `public.cp_feature_changes_v1`. **History** shows up to
50 entries at or before the displayed revision, newest first. If journal
reads are unavailable, `history` is null and the tab stays hidden. Audit
writes remain mandatory. The journal excludes credentials, binding documents
and theme content. Export desired settings separately and back up
the database and Redis. Jobservice queues and PostgreSQL have
separate commit boundaries. If the network fails during a write, check the
current revision and Jobservice state before retrying. A failed database
commit after submission attempts to stop the new job.

## Test locally

From the patched Harbor `src` directory, run the optional integration test
as a non-root user with PostgreSQL `initdb` and `pg_ctl` on the path.

```sh
CP_ADMIN_TEST_POSTGRES=1 go test -count=1 -tags=include_oss,include_gcs ./pkg/cpadmin
```

This starts an isolated PostgreSQL server using a private Unix socket.
The test covers concurrent saves, journal permissions, public branding,
route pauses, cache settings and resets. It uses a synthetic Harbor admin
context and no live registry or package service.

## Recovery and rollback

Stop recurring transfers and check active jobs. Complete the upgrade on all
Core replicas before using new fields. Older builds strictly reject unknown
settings. Before downgrading to cp.8, back up the database and save the
current settings. Pause packages globally, reset route overrides and restore
branding defaults. Verify that `routeOverrides` is zero and `theme` is empty.
Check compatibility of all mounted and saved robot policies, especially
system robot bindings. Keep packages paused until the fallback deployment
enforces the intended route restrictions.

Save the current graph and robot settings in reviewed deployment
configuration, preserving **all** existing static password blocks.
Restore equivalent Portal flags and remove the `administration` flag.
Disable management on Core only after checking
the fallback mounted policies and the older image's compatibility with them.
Disabling management bypasses stored overrides. The tables remain intact
for recovery. Back up these tables before any later schema cleanup.
