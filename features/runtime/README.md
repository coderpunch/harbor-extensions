# Shared Core routes

The [runtime patch](010-extension-hooks.patch) registers two paths under
`/api/cp/v1/` after the normal Core authentication, CSRF and read-only
middleware. Forward the whole `/api/` prefix to Core. Preserve the original
request path, authorization and origin headers. Keep Core on the same origin
as the Portal.

| Path | Access |
| --- | --- |
| [`identity`](../workload-identity/README.md) | System administrators can inspect the mounted configuration, validate a proposed change or probe keys for an existing binding. |
| [`pkg/`](../packages/README.md) | Authenticated package clients require project permissions and a configured backend. |

Both paths skip the outer database transaction. They do not write Harbor
data, and external network requests should not pin an open transaction.
The patch also pins the AWS RDS signing module for the shared PostgreSQL
client. This layer has no deployment settings of its own. Follow each
feature guide to enable or disable its configuration.
