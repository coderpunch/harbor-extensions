# Package repositories

Use `https://harbor.example.org/api/cp/v1/pkg/{format}/{project}/` as the
client endpoint. Core also accepts `/pkg/{format}/{project}/` as an alias.
When using the alias, route both prefixes to Core through the same protected
ingress. Core generates canonical download links under `/api/cp/v1/pkg/`.
Scope client credentials to both paths or use the canonical endpoint alone.
Choose one backend for each project and format.

[Linked package reads](linked.md) can search approved npm, Maven and
Cargo routes. Writes stay in the requested project. Use the
[Portal package browser](../../portal/packages.md) for setup instructions
and details from authorized repositories.

[Signed package review](review.md) can require a publisher signature and
an independent Trivy review before admitting or serving immutable payloads
in all seven Harbor-hosted and cached formats. Enable it per route.

* **Harbor storage** publishes OCI artifacts through the local Harbor Core
  distribution API. Use [native.json](native.json) as a starting point.
* **Harbor pull-through cache** uses Harbor storage to fill read-only package
  routes from approved HTTPS repositories. See [configuration and limits](cache.md)
  and [cache.json](cache.json).
* **External storage** connects an existing repository manager or a caching
  proxy. Use [example.json](example.json). Omitting `storage` keeps this mode.
  The external manager owns inventory, quotas, retention and upstream caching.

## Configure Core

1. Keep only the routes you need. Replace `demo` and `7` with the Harbor
   project name and numeric ID. Core checks both on every request so that
   recreated projects cannot inherit access.
2. Set the URL and credentials as described below. Restrict egress to trusted
   HTTPS destinations, install their issuing CAs, and protect both the JSON
   and credential files from modification. Write access to the JSON grants
   control over where credentials are sent.
3. Mount the JSON read-only. Set `HARBOR_PACKAGE_REPOSITORIES_CONFIG` to the
   absolute path and restart every Core replica. Missing or invalid configured
   files stop startup. Restart after edits or credential rotation. Unset the
   variable and restart to disable the feature.
4. Route the prefix to Core through the protected HTTPS ingress used for
   the Harbor API. Preserve Authorization and scoped npm names. Disable
   shared HTTP caching. Enforce request size, concurrency and rate limits.

### Harbor storage

Set `"storage": "harbor"` and `url` to this instance's **public HTTPS origin**
with a final slash. Core needs to reach this origin on `/v2/`. Generated
package links always use this trusted origin. Enable registry relative URLs
or make its upload Location match the origin exactly. Disable redirects to
object storage. Keep authentication on all endpoints.

Create a dedicated project robot for storage with repository pull and, if
publishing, seeding or caching, push. Mount a secret file containing one HTTP
`Basic <base64(username:secret)>` value at `authorization_file`. Use the
current full project robot name, for example `robot$demo+storage`. Keep this
credential separate from client credentials. Rotation requires a restart
because Core reads this file at startup. A read-only route without upstream caching
can use a pull-only storage robot. Each operation first checks the client's normal
Harbor project permissions.

Each object lives in `<project>/cp-packages/<format>`. The OCI manifest
has type `application/vnd.coderpunch.package.v1`, a config binding repository
and path, an `org.coderpunch.package.path` annotation and one data layer.
Harbor can account for these artifacts in project inventory and quota. They
do not become container images. Do not assume the configured image scanner
understands the package bytes. Use [package review](review.md) for a
separate approval process and signed quarantine decisions.

* Payload tags are `p-` followed by the lowercase SHA-256 of the decoded
  relative path. The gateway rejects replacement with different bytes.
  Protect these tags with a matching Harbor immutability rule. Keep all
  payload and metadata tags in retention policies. Independent cleanup
  can leave an index referring to removed files.
* Generated indices use internal `.meta/` paths and mutable `m-` tags.
  The gateway uploads content first, then updates the index. A failure
  between them can leave an unindexed artifact. Inspect inventory and retry
  with identical content. Changes to metadata and payloads are separate
  registry operations.
* Harbor project push rights also permit direct registry access. Trust
  project publishers accordingly. Use dedicated projects, restrict direct
  write access to these repositories at ingress where required and avoid
  independent writers. Gateway validation does not cover direct OCI pushes.
* Core serializes writes per repository through its existing shared Redis
  connection. Busy writes return 409 with Retry-After. A failed lease
  acquisition due to Redis errors returns 503. Each ten-minute request has
  an eleven-minute lease. After an unclean exit, retry after the lease
  expires. Redis failover can lose locks and requires checking the index.
* Core allows four simultaneous native transfers per process. Give it a
  writable private temporary directory with space for the staged files.
  Raw uploads and downloads are capped at 256 MiB each. The whole blob is
  verified before serving even a single byte range. HEAD reads the validated
  manifest. Size resources for in-memory parsing of supported package formats.

### Quotas and interrupted writes

Account for the config and manifest as well as the package. An isolated
Harbor Core 2.16.0 test with PostgreSQL, Redis and Distribution recorded a
4,480-byte Go module zip as a 5,108-byte PACKAGE artifact. Repeating the
same upload left usage unchanged. Exact overhead varies by path and content.

The gateway returns 502 when Core refuses a registry operation. Check Core
logs, the project's storage quota and the storage robot before retrying.
At a full quota, Core rejected the first blob and usage stayed unchanged.
With 512 bytes still available, Core accepted a 79-byte config blob and
rejected the payload. Usage rose by 79 bytes although no package was
visible. After increasing the quota, retrying the same object succeeded
and total usage matched the two visible artifacts. A failed write can
therefore consume space. Account for incomplete uploads during cleanup.

### Native publishing

| Format | Behavior |
| --- | --- |
| npm | Scoped and unscoped publication with SHA-512 integrity, one version and dist-tag per upload, registry-generated metadata and tarball links. Maximum 24 MiB JSON, 128 MiB unpacked and 4 MiB index per name. Opt in to [distribution tags, deprecation and logical unpublish](npm.md). No provenance attachments or alternate-source dependency URLs. |
| PyPI | Twine uploads wheels and source archives. pip reads [JSON and HTML simple indexes](pypi.md) with generated file links and SHA-256. Maximum 64 MiB form, 256 MiB expansion and 4 MiB combined index per project. No attestations. |
| Cargo | [Publish, fetch, yank or restore](cargo.md) via a sparse index, generated authenticated config and checksum. [Search and list owners](cargo.md#search-and-list-owners) on hosted and cached routes. Dependencies can reference the current registry or crates.io. Maximum 1 MiB metadata, 32 MiB compressed crate, 128 MiB unpacked and 4 MiB index per crate. |
| Maven | PUT releases, POMs, checksums and repository metadata. `maven-metadata.xml` and its common checksum files are mutable. Replacing an existing snapshot payload at a fixed path is unavailable. |
| Nix | PUT NAR files and narinfo objects. Seed `nix-cache-info` separately. Use signed cache metadata and verify signatures in Nix. |
| Go and Homebrew | Seed a complete module proxy tree or bottle tree and exact metadata. Clients read the stored bytes. Go version lists and latest metadata and Homebrew JSON metadata can advance. For on-demand fetching, configure a [cache route](cache.md) separately. |

### Seeding a native tree

For Go, Homebrew or Nix only, `"seed": true` enables a separate PUT at
`_seed/<relative-path>`. The caller must be a Harbor system administrator
or an authenticated project robot belonging to the target project, with
repository push permission. Include the exact SHA-256 hex digest. Upload the
files before the corresponding metadata. Validate paths, signatures, hashes
and all URLs in this trusted input outside the gateway. Disable seeding
after provisioning if ongoing updates are unnecessary.

```sh
file=./v1.2.3.zip
base=https://harbor.example.org/api/cp/v1/pkg/go/demo
path=example.org/fixture/@v/v1.2.3.zip
digest=$(sha256sum "$file" | cut -d' ' -f1)
curl --fail --netrc-file "$HARBOR_NETRC" -H "X-Checksum-Sha256: $digest" \
  --upload-file "$file" "$base/_seed/$path"
curl --fail --netrc-file "$HARBOR_NETRC" "$base/$path" -o downloaded.zip
cmp "$file" downloaded.zip
```

### External storage

Point `url` at an isolated HTTPS repository base ending in `/`. Give each
project a separate repository and credential. Never target a management
server root, a shared filesystem containing secrets or a public bypass.
Every reachable object below the base is readable by users with project
pull rights. If needed, set `authorization_file` to an absolute path to a
mounted secret containing a single Basic or Bearer header value. Never put
credentials in URLs. The gateway does not pass client credentials through.

## Access and package clients

Use explicit Harbor HTTP Basic authentication (for example a dedicated
project robot) or a Harbor-accepted OIDC API Bearer token. Session cookies,
anonymous access, browser Origin headers and internal solution accounts
are refused. The registry workload identity exchange at `/service/token`
only issues Docker registry tokens. Those tokens and `wi-` credentials do
not authenticate these package calls. Avoid passing secrets on command lines
or storing them in checked-in client profiles.

GET and HEAD require `repository:pull`. Harbor's public-project policy can
grant pull to any signed-in user. Use a private project for restricted data.
Cache routes reject writes with 403. [Hosted npm changes](npm.md) require
explicit configuration and check repository delete rights for withdrawals.
Regular uploads require `"publish": true` on a supported route and
`repository:push`. Harbor read-only mode still applies. Use a backend that
enforces immutable versions when required. Block upstream lookup of your
private namespaces to prevent disclosure and dependency confusion.

| Format | Client setup and backend contract | Optional write |
| --- | --- | --- |
| `npm` | Set the registry and path-scoped `_auth` in a private npmrc. For an external manager configure its public tarball prefix. Scoped package names are encoded as one segment. The `-/` account, audit and search API is unavailable. | PUT a package name or scoped name |
| `pypi` | Use `…/simple/` as the pip index with keyring or host credentials. Use a [PEP 691 JSON index](https://packaging.python.org/en/latest/specifications/simple-repository-api/) and relative file links. Only external forwarding requires JSON. Hosted and cached indexes also support HTML. | POST to the root or `legacy/` with a compatible upload service |
| `maven` | Set the mirror URL and matching server ID in Maven settings with protected credentials. Support for repository-layout artifacts and metadata. | PUT an artifact path with two or more directory levels |
| `cargo` | Set a `sparse+https://…/` index. For an external manager configure `config.json` with `auth-required`, external `dl` and `api` URLs under the gateway. Use a credential provider supplying the full Basic or Bearer header value. | PUT `api/v1/crates/new`. Hosted projects also support [yank and undo](cargo.md) with push permission. |
| `nix` | Configure an HTTPS binary cache substituter, netrc and trusted public cache keys. Use relative NAR URLs and verify signatures on clients. | PUT a hash-named `.narinfo` or `nar/<hash>.nar` file with optional compression suffix |
| `go` | Set GOPROXY to the gateway without direct fallback. Use GOAUTH or netrc and set checksum service policy for private modules. Configure an [optional checksum database](sumdb.md) on a cache route or use a prefilled tree. | Read only |
| `homebrew` | Serve bottle files and metadata at paths matching your formula URLs. Use a client able to authenticate every request or a local credential helper. A cache can also [mirror Homebrew Core OCI bottles](homebrew.md). No Git tap hosting. | Read only |

In external mode the gateway preserves bytes and does no metadata or URL rewriting.
Every download link must resolve through the same route for access controls
to apply. Configure absolute URLs without embedded credentials or signed
query strings. There is no redirect following. Signed URLs, query parameters,
hidden path segments, unpublish, DELETE and administrative APIs are outside
this interface. Response bodies use attachment disposition, a restrictive
sandbox and JSON or binary media types. Client-specific MIME requirements
can prevent transparent use. Single byte ranges are supported.

Uploads need a Content-Length and allow up to 256 MiB with no HTTP content
encoding. For external writes the timeout is 90 seconds and the receipt limit is 1 MiB. Downloads
have a ten-minute timeout. An external write may have succeeded even if Core
returns an error. Check the package manager before retrying.

For native caches the [supported upstream layouts](cache.md#supported-layouts)
are narrower. The same project authorization and storage limits apply on hits,
refreshes and initial downloads.

## Run the external example backends

[Compose](compose/compose.yml) provisions a [Verdaccio cache](https://www.verdaccio.org/docs/linking-remote-registry/)
for public npm, a [caching nginx proxy](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_cache_path)
for Maven Central, and an HTTPS static repository tree. The compose stack
is read-only for package clients. It publishes no host ports. Use this on a
disposable network first. Pin reviewed image digests before production use.

Prepare a trusted TLS certificate for `packages.internal`. Put
`fullchain.pem` and `privkey.pem` outside the checkout. Place only public test
package files in the static data tree under `pypi/`, `cargo/`, `nix/`, `go/`
and `homebrew/`. For PyPI, provide `pypi/simple/<name>/index.json` and backing
files. Empty directories contain no packages. Adjust
[Verdaccio's URL prefix](compose/verdaccio.yaml) to match your project.
Keep [VERDACCIO_PUBLIC_URL](https://www.verdaccio.org/docs/env/) at the
external origin without a path.

```sh
cd features/packages/compose
export HARBOR_ORIGIN=https://harbor.example.org
export PACKAGES_TLS_DIR=/etc/harbor/packages-tls
export PACKAGES_DATA_DIR=/srv/harbor/package-files
docker compose config --quiet
docker compose up -d
```

Attach Core to the `harbor-packages` Docker network in its deployment
configuration. Keep all other clients off this network. Its listeners
rely on isolation. Only the backend services need outbound internet access
for the public caches. The static trees can instead be replaced by dedicated
HTTPS managers per format. Publishing requires separate writable backends.

## Verify on a disposable deployment

With a read-only robot and credentials stored in a protected netrc file,
check both metadata and the actual package download. For example, run

```sh
curl --fail --netrc-file "$HARBOR_NETRC" \
  https://harbor.example.org/api/cp/v1/pkg/npm/demo/is-number
```

Inspect the returned tarball URLs before using them. Repeat the download
and check the repository manager's cache logs. Verify a private project
denies an unrelated robot, a pull-only robot cannot upload, a replaced
project is refused and an ordinary Harbor registry login still works.
The Go suite exercises Harbor's Basic middleware, permission evaluator and
TLS gateway using simulated database records. On a development host with
npm, pip and Go installed, run the following from the prepared Harbor
`src/` tree to check client metadata lookups against loopback fixtures.

```sh
HARBOR_PACKAGE_CLIENT_TESTS=1 go test -mod=readonly -v ./pkg/cppackages
```

The image smoke test loads the external example configuration. For optional
native publication and download checks, install npm, Twine, pip, Cargo and
rustc locally and run against isolated TLS OCI registry fixtures.

```sh
HARBOR_PACKAGE_CLIENT_TESTS=1 HARBOR_PACKAGE_TWINE_TEST=1 \
  HARBOR_PACKAGE_CARGO_TEST=1 go test -mod=readonly -v ./pkg/cppackages
```

On an isolated Harbor deployment also check that publishing creates a
PACKAGE artifact in the correct repository, project usage increases,
a too-small quota prevents another publication and storage robot rotation
works after restarting Core.
