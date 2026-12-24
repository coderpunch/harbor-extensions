# Cargo repositories

For a hosted registry, choose the Cargo entry from [native.json](native.json)
with `"storage": "harbor"` and `"publish": true`. For a read-only proxy,
configure a [Cargo cache](cache.md). Follow the [storage and
ingress instructions](README.md#harbor-storage). Route both the optional
`/pkg/cargo/demo/` alias and the canonical `/api/cp/v1/pkg/cargo/demo/`
path to Core if clients use the alias. The generated `config.json` directs
Cargo to the canonical API and download URLs.

In `.cargo/config.toml`, set the index URL with its final slash.

```toml
[registries.gateway]
index = "sparse+https://harbor.example.org/api/cp/v1/pkg/cargo/demo/"
credential-provider = "cargo:token"
```

Supply the complete client Authorization value through the credential
provider. For example, inject `CARGO_REGISTRIES_GATEWAY_TOKEN` from a secret
manager with the value `Basic <base64(username:secret)>`. Keep the storage
robot credential separate. Readers need project repository pull permission.
Publishers also need repository push permission.

## Search and list owners

Run these commands with a pull credential. For example, a search for
`fix` can find a crate published as `Fixture`.

```sh
cargo search fix --limit 10 --registry gateway
cargo owner --list Fixture --registry gateway
```

The [Cargo registry API](https://doc.rust-lang.org/cargo/reference/registry-web-api.html)
uses two authenticated read endpoints under each configured Cargo route.

* `GET api/v1/crates?q=fix&per_page=10` searches names by case-insensitive
  substring. The search accepts up to 128 ASCII letters, digits, spaces,
  hyphens or underscores. Results put prefix matches first, then sort by
  name. Each shows the highest version still available for new resolutions
  and its Harbor project. An empty term matches all names. The default limit
  is 10 and the maximum is 100.
* `GET api/v1/crates/Fixture/owners` identifies the owning Harbor project
  as a team such as `harbor:demo`. This represents the project controlling
  the hosted or cached copy. Individual members and upstream publishers
  stay private. Grant or revoke access in Harbor. The gateway rejects
  `cargo owner --add` and `--remove`.

Search reads the existing Harbor PostgreSQL artifact and tag catalog. It
verifies the current sparse indexes through Core, including seeded indexes.
No schema change or backfill is required. It accepts up to 2,048 matching
index tags per project and checks up to 128 candidate crates across all
projects within 20 seconds. Narrow a broad query after HTTP 422. A lookup
or integrity failure returns an error in place of partial results.

For [linked projects](linked.md), the first authorized project containing
the crate wins. A crate with every version yanked still has an owner and
shadows lower-ranked copies. It is omitted from search.

A [proxy cache](cache.md) lists only fresh indexes already fetched through
the current route and credential scope. Search terms are never forwarded to the package origin.
Fetch the crate through its direct cache endpoint to warm or refresh an
entry. Expired entries in a linked destination stop lookup to prevent
switching silently to a different source. If a client cached an older
`config.json` without an API URL, refresh its sparse index configuration.

## Publish and withdraw a version

For a crate named `fixture` at version `1.2.3`, run these commands from the
crate directory to publish it, withdraw it from new resolutions, then
restore it.

```sh
cargo publish --registry gateway
cargo yank fixture --registry gateway --version 1.2.3
cargo yank fixture --registry gateway --version 1.2.3 --undo
```

Both [yank and undo](https://doc.rust-lang.org/cargo/reference/registry-web-api.html#yank)
require repository push permission. The gateway accepts empty-body
`DELETE api/v1/crates/{name}/{version}/yank` and
`PUT api/v1/crates/{name}/{version}/unyank` requests on the hosted route.
Use the exact published name and version. Repeating an operation succeeds
without writing another index revision. Caches and external routes reject
both operations.

Yanking changes the sparse index. Existing lockfiles can still fetch
the original archive with the same checksum. The version remains reserved.
If a crate exposed a credential, revoke it immediately.

## Verification

From the prepared Harbor `src` tree, run the following as an unprivileged
Linux user with Cargo, rustc and PostgreSQL 16 tools on the path. The tests
use a disposable database, synthetic credentials and local registries.

```sh
HARBOR_PACKAGE_CARGO_TEST=1 HARBOR_PACKAGE_TEST_POSTGRES=true \
  go test -mod=readonly -count=1 -run Cargo ./pkg/cppackages
```
