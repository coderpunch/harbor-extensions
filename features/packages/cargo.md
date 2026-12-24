# Hosted Cargo registry

Configure the Cargo entry from [native.json](native.json) with
`"storage": "harbor"` and `"publish": true`. Follow the [storage and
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
