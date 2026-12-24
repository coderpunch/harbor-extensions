# Go checksum database proxy

Use a [Go cache route](cache.md) to fetch signed checksum records and tiles
alongside modules. The checksum service is opt-in per project. It uses the
same Harbor pull permission, OCI project storage and refresh policy as the
module cache. Hosted trees and external storage do not enable this service.

## Configure a project

Add `sumdb` inside the Go entry's `upstream` object. Here is an example
with a module mirror and the public checksum database. Before deploying,
verify the public verifier independently against the trusted Go toolchain
source in `src/cmd/go/internal/modfetch/key.go` for your installation.
The example pins the Ed25519 public verifier
for `sum.golang.org`. Never put a signing key in this file.

```json
{
  "url": "https://mirror.example.org/go/",
  "refresh_seconds": 300,
  "sumdb": {
    "url": "https://sum.golang.org/",
    "verifier": "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
  }
}
```

Choose a dedicated HTTPS service providing direct GET responses for
`lookup/`, `tile/` and `latest` below the configured prefix. Authenticated
module mirrors are supported. Checksum requests are always anonymous
upstream, even on the same host. Core ignores client credentials when
contacting either source. Do not point public services at private module
names. Set `GONOSUMDB` or `GOPRIVATE` for your private prefixes and apply
network egress controls on both clients and Core.

After restarting Core, clients can use the normal
[Go checksum database protocol](https://go.dev/ref/mod#checksum-database).

```sh
export GOPROXY=https://harbor.example.org/api/cp/v1/pkg/go/demo
export GOSUMDB=sum.golang.org
export GOAUTH=netrc
```

Store pull-only Harbor credentials in the protected netrc file. The Go
client first checks `$GOPROXY/sumdb/sum.golang.org/supported`. Core answers
that probe locally for the configured name. A configured cache returns 403
for a probe naming another database. Go can try a direct connection if a
proxy returns 404 or 410. To pin the checksum destination explicitly,
set the two-field value below and restrict client egress to Harbor.

```sh
export GOSUMDB='sum.golang.org https://harbor.example.org/api/cp/v1/pkg/go-sumdb/demo'
```

Both paths share one cache. Use a custom database's independently trusted
public verifier in place of the short name for an internal service.
Keep client verification enabled. Core checks the pinned signature on
signed tree heads, requested record identity and tile framing before
storage and on reads. It returns the original bytes, including any other
signatures. The Go client checks record inclusion, tree consistency and
module contents under its own trust policy. An invalid or missing signature
at the gateway fails the lookup. Only canonical module versions and
height-eight tiles are supported. The metadata size limit is 8 MiB.

## Verify

Run the isolated checks from a prepared Harbor `src/` tree.

```sh
HARBOR_PACKAGE_GO_TEST=1 go test -mod=readonly -count=1 -race \
  -run '^TestCache(SumDB|GoVerifiedDownload)' ./pkg/cppackages
```

The test uses an ephemeral signing key, a local module mirror, a Go
checksum server and a TLS OCI registry. Three empty client caches
download the same module with verification enabled. After stopping both
upstreams, the test repeats the download using the probe and then the
explicit checksum URL. A fourth client rejects a changed go.mod file.
The gateway tests exercise project permissions separately.
