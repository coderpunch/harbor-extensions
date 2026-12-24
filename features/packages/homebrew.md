# Homebrew bottle mirrors

Use a [cache route](cache.md) with `"format": "homebrew"` and a dedicated
trusted HTTPS mirror. The upstream root can contain both API metadata and
Homebrew Core's OCI bottle paths. The source needs to serve complete
responses directly, without token challenges, redirects to object storage
or query parameters. A public GHCR origin alone does not meet those
requirements. Keep the storage robot and mirror credentials separate.

## Mirror layout

| Relative source path | Semantics |
| --- | --- |
| `api/formula/openssl@3.json` | Individual formula metadata |
| `api/formula.jws.json` | Aggregate signed metadata, returned unchanged |
| `v2/homebrew/core/openssl/3/manifests/3.4.1` | Tagged OCI image index with platform descriptors and Homebrew bottle annotations |
| `v2/homebrew/core/openssl/3/blobs/sha256:<64 lowercase hex digits>` | Gzip bottle addressed by its SHA-256 digest |

For a versioned formula such as `openssl@3`, Homebrew uses `openssl/3`
inside the OCI image path. It also maps `+` in formula names to `x`.
Core accepts ordinary names and numeric version suffixes including dotted
versions. A request can only read from the configured prefix. Core does
not follow links in the index or process generic OCI push, token, tag
listing or repository discovery requests here.

The index is mutable. Core requests an OCI index and checks its structure
and Homebrew annotations, retaining its original bytes. For a bottle, Core
checks the URL digest before storage and requires the same digest on every
cache hit. The client must still verify the bottle checksum against a
trusted formula and validate signed API data. Use [the cache guide](cache.md)
to review freshness, direct registry permissions, limits and removal.

## Client setup

With a trusted local tap or separately provisioned formulae, set the
[Homebrew artifact mirror](https://docs.brew.sh/Manpage#environment)
to the authenticated package root.

```sh
export HOMEBREW_ARTIFACT_DOMAIN=https://harbor.example.org/api/cp/v1/pkg/homebrew/demo
export HOMEBREW_ARTIFACT_DOMAIN_NO_FALLBACK=1
```

Use a dedicated pull-only account through a credential helper that scopes
authorization to this origin. Homebrew 5.0.0 can send the Basic payload in
`HOMEBREW_DOCKER_REGISTRY_BASIC_AUTH_TOKEN` for OCI bottles. Only provide
it inside a restricted process with a fixed mirror and blocked external
egress. Keep credentials out of command lines, logs and shell history.
Keep Homebrew's verification checks enabled.

If your mirror also serves compatible signed metadata within the 8 MiB
per-index limit, set `HOMEBREW_API_DOMAIN` to
`$HOMEBREW_ARTIFACT_DOMAIN/api`. API requests need their own origin-scoped
authentication. Full upstream aggregate indexes can exceed that limit.
The bottle mirror setting does not cover arbitrary source archives, Git
taps or every Homebrew connection. Restrict client egress if you require
all downloads to stay internal. Bottles over 256 MiB exceed the payload
limit.

## Verify

Run the route and integrity checks from the prepared Harbor `src/` tree.

```sh
go test -mod=readonly -count=1 -run '^TestCacheBrewOCI' ./pkg/cppackages
```

For an independent client drill, use a disposable environment with
Homebrew, a trusted local formula such as `local/test/fixture@1`, a known
bottle checksum and a matching OCI index and blob on a test mirror.
Configure the artifact domain and authorization as above. Run
`brew fetch --force --force-bottle local/test/fixture@1`. Verify one
upstream request per object. Stop the mirror and repeat before the index
expires, with an empty Homebrew cache. Confirm that both responses report
`X-Harbor-Package-Cache: hit` and the client verifies the bottle again.

An isolated Linux drill used Homebrew 5.0.0 and portable Ruby 3.4.5, a
local test tap, test-only Basic headers, a TLS source and a temporary OCI
registry. The client ran without IP sockets and used a local Unix socket
for its HTTP requests. Both fetches passed. This tested bottle retrieval.
Harbor authorization is checked separately. Public GHCR, real upstream
signatures and installation remain outside this drill.
