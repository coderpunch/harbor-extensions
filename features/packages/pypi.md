# Python package repositories

Configure a `pypi` route in the [package gateway](README.md). Set pip's
index URL to the route plus `simple/`. Keep credentials in a keyring or a
protected netrc file. For example, to download a wheel from project `demo`
without installing it, run

```sh
python3 -m pip download --no-deps --only-binary=:all: \
  --index-url https://harbor.example.org/api/cp/v1/pkg/pypi/demo/simple/ \
  demo-pkg==1.2.3
```

Use a single trusted index for private packages. Check pip configuration for
extra indexes that could disclose private names or supply competing releases.

## Choosing a route

| Mode | Supported operations |
| --- | --- |
| [Harbor storage](README.md#native-publishing) | Upload one wheel or source archive with Twine at the route root or `legacy/`. Read the project list at `simple/`, individual projects and distribution files. |
| [Harbor pull-through cache](cache.md) | Read individual projects, distribution files and hash-pinned metadata. The cache has no root listing or upload endpoint. |
| External storage | The configured service handles publication and storage. Use PEP 691 JSON indexes with relative file links. |

On Harbor storage and cache routes, Core serves a subset of the
[Simple Repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/).
It normalizes project names, so `Demo_Pkg` resolves to `simple/demo-pkg/`.
Clients can request JSON (`application/vnd.pypi.simple.v1+json`) or HTML
(`application/vnd.pypi.simple.v1+html` or `text/html`). Core defaults to JSON.
Unsupported media types return HTTP 406.

## Configuring a cache source

Set `upstream.url` to the HTTPS prefix **above** `simple/`. Core asks for
PEP 691 JSON and also accepts PEP 503 HTML. A static HTML project page needs
at least one plain filename link. Its text must match the URL basename and
its fragment must be `#sha256=<hex digest>`. JSON file entries need
`hashes.sha256`. Every entry must pass validation, including older releases.
Indexes containing unsupported files such as eggs, unpinned archives, or
links with credentials, redirects or query strings can prevent installation.

Place wheels, `.tar.gz` and `.zip` source archives beside the project index or
under the same root's `packages/` prefix. Relative links such as
`../../packages/demo_pkg-1.2.3-py3-none-any.whl` work. For a separate file
server, pin `upstream.assets_url` to its HTTPS prefix. Core reads that
prefix anonymously. The [cache configuration](cache.md#configuration)
explains credential isolation and refresh behavior.

Core builds fresh listings with Harbor URLs, SHA-256 digests, Python version
requirements and yanked flags or reasons. It never forwards upstream HTML
markup to pip. For [PEP 714](https://peps.python.org/pep-0714/) and legacy
PEP 658 metadata, Core accepts a SHA-256 hash under `core-metadata` or
`dist-info-metadata` and emits both spellings. It fetches only the validated
file URL plus `.metadata` and verifies the advertised digest before serving
the result. For hashless advertisements, pip can read the archive instead.
The gateway trusts the upstream index for these hashes. It does not compare
sidecar contents with the archive or verify publisher attestations.

## Local checks

From the patched Harbor `src` directory, with Python 3, pip and Twine installed,
run the targeted tests against local fixtures.

```sh
HARBOR_PACKAGE_CLIENT_TESTS=1 HARBOR_PACKAGE_TWINE_TEST=1 \
  go test -mod=readonly -race -count=1 \
  -run '^(TestCachePyPI|TestCacheCredentialIsolation|TestPyPI)' ./pkg/cppackages
```
