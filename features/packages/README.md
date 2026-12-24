# Package repositories

Core can front a dedicated repository for each Harbor project and format.
Clients use `https://harbor.example.org/api/cp/v1/pkg/{format}/{project}/`.
A package manager behind that URL owns storage, indices, package validation,
retention, backups, write policies and upstream caching. Harbor's OCI scanner,
tag immutability, quotas, replication and portal inventory do not cover these
packages.

## Configure Core

1. Copy [example.json](example.json). Keep only the routes you need. Replace
   `demo` and `7` with the Harbor project name and numeric ID. Core checks
   both on every request so a recreated project does not inherit access.
2. Point each `url` at an isolated, trusted HTTPS repository base ending in
   `/`. Restrict Core's network egress to those backends and install the
   issuing CA. Give each project a separate repository and credential. Never
   target a management server root, a shared filesystem containing secrets or
   a repository with a public bypass. Every reachable object below the base
   is readable by users with project pull rights.
3. If the backend requires credentials, set `authorization_file` to an absolute
   path to a mounted secret containing one `Basic <base64>` or `Bearer <token>`
   header value. A final newline is optional. Grant only package data access.
   Avoid credentials in URLs. Core builds a fresh request and does not pass
   client credentials through to the backend.
4. Mount the JSON read-only. Set `HARBOR_PACKAGE_REPOSITORIES_CONFIG` to the
   absolute path and restart all Core replicas. Missing or invalid configured
   files stop startup. Restart after edits or credential rotation. Unset the
   variable and restart to disable the feature.
5. Route the prefix to Core through the same protected HTTPS ingress as the
   Harbor API. Preserve the original URI and Authorization header, including
   the encoded slash in scoped npm names. Disable any shared HTTP response
   cache at the ingress. Enforce request size, concurrency and rate limits.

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
Writes require `"publish": true` on a supported route and
`repository:push`. Harbor read-only mode still applies. Use a backend that
enforces immutable versions when required. Block upstream lookup of your
private namespaces to prevent disclosure and dependency confusion.

| Format | Client setup and backend contract | Optional write |
| --- | --- | --- |
| `npm` | Set the registry and path-scoped `_auth` in a private npmrc. Configure the manager's external tarball prefix. Scoped package names are encoded as one segment. The `-/` account, audit and search API is unavailable. | PUT a package name or scoped name |
| `pypi` | Use `…/simple/` as the pip index with keyring or host credentials. Use a [PEP 691 JSON index](https://packaging.python.org/en/latest/specifications/simple-repository-api/) and relative file links. HTML-only simple indices are incompatible. | POST to the root or `legacy/` with a compatible upload service |
| `maven` | Set the mirror URL and matching server ID in Maven settings with protected credentials. Support for repository-layout artifacts and metadata. | PUT an artifact path with two or more directory levels |
| `cargo` | Set a `sparse+https://…/` index. Configure `config.json` with `auth-required`, external `dl` and `api` URLs under the gateway. Use a credential provider supplying the full Basic or Bearer header value. | PUT `api/v1/crates/new` |
| `nix` | Configure an HTTPS binary cache substituter, netrc and trusted public cache keys. Use relative NAR URLs and verify signatures on clients. | PUT a hash-named `.narinfo` or `nar/<hash>.nar` file with optional compression suffix |
| `go` | Set GOPROXY to the gateway without direct fallback. Use GOAUTH or netrc and set checksum service policy for private modules. Supply a Go proxy or prefilled module proxy tree. | Read only |
| `homebrew` | Serve bottle files and metadata at paths matching your formula URLs. Use a client able to authenticate every request or a local credential helper. OCI bottles still use Harbor's registry. No Git tap hosting. | Read only |

The gateway preserves package bytes and does no metadata or URL rewriting.
Every download link must resolve through the same route for access controls
to apply. Configure absolute URLs without embedded credentials or signed
query strings. There is no redirect following. Signed URLs, query parameters,
hidden path segments, unpublish, DELETE and administrative APIs are outside
this interface. Response bodies use attachment disposition, a restrictive
sandbox and JSON or binary media types. Client-specific MIME requirements
can prevent transparent use. Single byte ranges are supported.

Uploads need a Content-Length and allow up to 256 MiB with no HTTP content
encoding. The timeout is 90 seconds and the receipt limit is 1 MiB. Downloads
have a ten-minute timeout. An external write may have succeeded even if Core
returns an error. Check the package manager before retrying.

## Run the example backends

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

The image smoke test loads the sample configuration. These tests do not
provision a complete package manager or run end-to-end publication.
