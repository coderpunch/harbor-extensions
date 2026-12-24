# Read npm, Maven and Cargo packages across projects

A client can point to one private project and read packages from several
projects it can already pull from. For example, developers can publish local
packages to `front` and fetch a shared dependency from `approved` using
the same client URL. Their Harbor identity must have repository pull access
on both projects. No project inherits another project's permissions.

## Configure Core

1. Set up [Harbor storage](README.md#harbor-storage) independently on each
   project. Use the actual project IDs, the same HTTPS Core URL and a
   separate storage credential for each project.
2. Enable `linked_read` on the **entry** route in the read-only file named
   by `HARBOR_PACKAGE_REPOSITORIES_CONFIG`. This example enables publishing
   on `front`. Remove `publish` to keep the entry read-only.

   ```json
   {
     "repositories": [
       {
         "format": "npm",
         "project": "front",
         "project_id": 7,
         "storage": "harbor",
         "url": "https://harbor.example.org/",
         "authorization_file": "/run/secrets/front-packages",
         "publish": true,
         "linked_read": true
       },
       {
         "format": "npm",
         "project": "approved",
         "project_id": 8,
         "storage": "harbor",
         "url": "https://harbor.example.org/",
         "authorization_file": "/run/secrets/approved-packages"
       }
     ]
   }
   ```

3. Configure [linked projects](../linked-projects/README.md) with the
   following lookup order, either through the administrative interface or
   the file named by `HARBOR_LINKED_PROJECTS_CONFIG`. Review this shared
   graph carefully. It also controls linked OCI reads.

   ```json
   {"projects":{"front":["approved"]}}
   ```

4. Restart all Core replicas with matching settings. Point npm at
   `https://harbor.example.org/api/cp/v1/pkg/npm/front/`. Use a client
   credential with pull access to both projects. Keep each storage robot
   credential on the server. For Maven and Cargo add separate pairs of
   routes with `format` set to `maven` or `cargo`.

## Selection and access

* The entry must be a hosted npm, Maven or Cargo route. The setting
  defaults to false. Each link must have an enabled Harbor storage route
  for that format at the same Core URL. An intermediate route does not
  need `linked_read` unless clients also use it as an entry.
* The gateway examines the requested project first. It visits links in
  configured order, following descendants before siblings. The first
  occurrence of a project wins. The existing graph limits apply, including
  four links per path and 32 expanded links per entry.
* Each request checks the actor's pull access on every hop and verifies
  project IDs. Missing permissions, disabled routes, nonmatching repository
  filters and external routes exclude the branch. Public projects cannot
  draw from private projects. A changed ID or indeterminate project lookup
  fails the request. An unexpected storage error stops the search.
* Each destination uses its own storage robot against Core's OCI endpoint.
  Its native pull policies remain effective. The gateway stops traversal
  at projects requiring content trust, vulnerability prevention or the
  extension's scan policy. Their own content remains subject to those
  controls. The gateway cannot prove that a different project's package
  meets an ancestor's policy.
* Package caches can be terminal targets. Warm the index and files by
  reading the cache directly. Linked reads never contact the package
  upstream. An expired cached index requires a direct refresh. A cache
  miss on a selected package cannot switch its files to another source.
  Harbor's OCI proxy projects cannot act as package storage.
* The entry route keeps all writes, including publication, yanking and
  unpublishing. npm edits with `?write=true` and tag administration stay
  local. The [Portal](../../portal/packages.md) lists local package details.

| Format | Unit of selection |
| --- | --- |
| npm | The first package document owns the name, its dist-tags and tarballs. Generated tarball URLs point to the entry. An unpublished name still shadows lower-ranked packages. |
| Maven | The first project with the requested artifact or metadata file serves it. Checksums and signatures use that same project. |
| Cargo | The first sparse index for a crate owns its versions and downloads. [Search and owner listing](cargo.md) use the authorized routes. |

Version sets are not combined across projects. Review name collisions
before changing the graph. Keep client integrity checks and lockfiles
enabled. Use a dedicated namespace for private dependencies. A newly
published higher-ranked name can change what a later install selects.

## Verify and disable

Publish a test package to `approved` only. Fetch it through `front` and
compare its checksum with a direct fetch. Repeat with a user who lacks
pull permission on `approved` and confirm the package is unavailable.
Test a second hop with one missing intermediate grant. Publish a local
override and verify that it wins while `approved` is unchanged.

To stop linked package reads, remove `linked_read` from the entry route
and restart all Core replicas. Leave the graph intact if OCI users still
need it. Remove the field before downgrading to a release without support
for it. No package data needs migration.
