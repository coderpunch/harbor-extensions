# Shared Core routes

The [runtime patch](010-extension-hooks.patch) and [management hook](030-management.patch) register the routes under
`/api/cp/v1/` after the normal Core authentication, CSRF and read-only
middleware. Forward the whole `/api/` prefix to Core. Preserve the original
request path, authorization and origin headers. Keep Core on the same origin
as the Portal. For package clients also forward `/pkg/` to Core. Its
[alias](040-package-alias.patch) expands internally to `/api/cp/v1/pkg/`
before authentication. Keep both paths available for generated asset
links. Apply the same ingress protections, limits and timeouts to both.
Preserve encoded paths such as scoped npm names. Avoid redirects on writes.

| Path | Access |
| --- | --- |
| [`features`](../administration/README.md) | System administrators can inspect and change enabled features and submit approved transfers. |
| [`portal`](../administration/README.md) | Public, read-only access to Portal display preferences and branding. |
| [`packages`](../../portal/packages.md) | The signed-in package browser reads authorized routes and local metadata. Package managers keep using `pkg/`. |
| [`project-identity`](../../portal/identity.md) | Authorized project operators can change delegated bindings within their mounted trust settings. |
| [`identity`](../workload-identity/README.md) | System administrators can inspect the mounted configuration, validate a proposed change or probe keys for an existing binding. |
| [`organizations`](../organizations/README.md) | System administrators manage organizations and inherited project security policies. Delegates see only the organizations they administer. Other users access projects through Harbor. |
| [`reports` and `reports/export`](../reporting/README.md) | System administrators can inspect security findings and export a CSV file. |
| [`pkg/`](../packages/README.md) | Authenticated package clients require project permissions and a configured backend. |

These paths skip the outer database transaction. Live settings use a separate
PostgreSQL transaction. Native package writes pass through Harbor’s registry APIs.
The patch also pins the AWS RDS signing module for the shared PostgreSQL
client. This layer has no deployment settings of its own. Follow each
feature guide to enable or disable its configuration.
