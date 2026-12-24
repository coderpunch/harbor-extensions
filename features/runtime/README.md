# Shared Core routes

The [runtime patch](010-extension-hooks.patch) and [management hook](030-management.patch) register the routes under
`/api/cp/v1/` after the normal Core authentication, CSRF and read-only
middleware. Forward the whole `/api/` prefix to Core. Preserve the original
request path, authorization and origin headers. Keep Core on the same origin
as the Portal.

| Path | Access |
| --- | --- |
| [`features`](../administration/README.md) | System administrators can inspect and change enabled features and submit approved transfers. |
| [`portal`](../administration/README.md) | Public, read-only access to three display preferences. |
| [`identity`](../workload-identity/README.md) | System administrators can inspect the mounted configuration, validate a proposed change or probe keys for an existing binding. |
| [`pkg/`](../packages/README.md) | Authenticated package clients require project permissions and a configured backend. |

These paths skip the outer database transaction. Live settings use a separate
PostgreSQL transaction. Native package writes pass through Harbor’s registry APIs.
The patch also pins the AWS RDS signing module for the shared PostgreSQL
client. This layer has no deployment settings of its own. Follow each
feature guide to enable or disable its configuration.
