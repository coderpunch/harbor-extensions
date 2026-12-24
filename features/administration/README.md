# Live extension management

System administrators can change Portal preferences, enable or pause
federated sign-in and package routes, replace the project graph, save reviewed
robot bindings and manage transfer schedules. Changes apply to all Core
replicas using the same PostgreSQL database. This feature is off by default.

## Enable the panel

1. Start with matching Core, Jobservice and Portal images on a disposable
   installation. Take a database backup. Confirm the ordinary local Harbor
   administrator login works.
2. Set `HARBOR_FEATURE_MANAGEMENT=true` on every Core replica. The first
   startup creates two tables in the public schema using the existing database
   role. They are separate from Harbor's migration version. Subsequent starts
   need read and update access to `cp_features_v1` and insert access to
   `cp_feature_changes_v1`. The [bootstrap SQL](../../overlay/pkg/cpadmin/store.go)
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

Core displays deployment-controlled settings for authentication to PostgreSQL,
pool monitoring, audit export, immutable tags, vulnerability policy and transfer
profile availability. Changes to these inputs require a rollout. A UI change
cannot add arbitrary issuer URLs, cloud credentials or transfer destinations.

## API and audit trail

The endpoints are under `/api/cp/v1`. Keep Harbor's normal authorization,
CSRF and read-only protections enabled. The public `GET /portal` response
contains only the three Portal preference booleans. `GET /features` requires
a Harbor system administrator and returns the current revision, feature list,
link graph and public job summaries. Read the effective federation policy
through the separate administrator-only `GET /identity` endpoint.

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
{"revision":"3","action":"schedule","profile":"archive","schedule":"0 30 2 * * *"}
```

| Action | Inputs and effect |
| --- | --- |
| `toggle` | Use `key` and boolean `enabled`. Keys are `branding`, `bookmarks`, `workloadIdentity`, `exchange`, `links` and `packages`. The last three require a configured policy, graph or backend. |
| `links` | Supply the full [graph](../linked-projects/README.md). A nonempty graph enables lookup. An empty `projects` object clears the graph. |
| `bindings` | Supply `bindings` containing a complete [robot policy](../workload-identity/README.md). Existing password locks and mounted issuer restrictions remain in force. |
| `run` and `cancel` | Specify a provisioned `profile` to queue a run or request cancellation of the last manual job. |
| `schedule` and `stop` | Specify the profile and, for scheduling, a six-field UTC `schedule` starting with zero. Stop the previous schedule before replacing it. |

Each successful write records an increasing revision, actor, operation,
target and time in `public.cp_feature_changes_v1`. The journal contains no
credential files or binding documents. Export desired settings separately
and back up the database and Redis. Jobservice queues and PostgreSQL have
separate commit boundaries. If the network fails during a write, check the
current revision and Jobservice state before retrying. A failed database
commit after submission attempts to stop the new job.

## Recovery and rollback

Stop recurring transfers and check active jobs. Save the current graph and
robot settings in reviewed deployment configuration, preserving **all**
existing static password blocks. Restore equivalent Portal flags and remove
the `administration` flag. Disable management on Core only after checking
the fallback mounted policies and the older image's compatibility with them.
Disabling management bypasses stored overrides. The tables remain intact
for recovery. Back up these tables before any later schema cleanup.
