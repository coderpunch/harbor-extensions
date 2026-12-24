# Manage hosted npm versions

These operations are optional. A project operator can enable npm deprecation,
distribution tags and logical unpublish together on a [hosted repository](README.md).
Keep this setting off for projects where releases must remain available by
their original npm URLs. The feature requires Harbor storage and publication.
It is unavailable for cache and external repositories.

## Enable and test

1. Back up the package metadata and check retention for both the mutable
   `m-*` index and immutable `p-*` payloads. Upgrade every Core replica before
   enabling changes. Mixed Core versions can restore old download behavior.
2. Add `"allow_delete": true` to the existing npm entry with
   `"storage": "harbor"` and `"publish": true`. Restart all Core replicas.
   Allow the package prefix, scoped names, the exact `?write=true` query
   on metadata reads and the required HTTP methods through the ingress.
3. Give each client its own Harbor credentials in a protected npm configuration
   scoped to the registry path. The storage robot still needs only pull and
   push. Keep direct access to the underlying OCI repositories restricted.
4. On a disposable project, publish a fixture with versions 1.0.0 and 2.0.0.
   Run these commands with that project's registry selected in the client.

```sh
npm dist-tag ls @example/fixture
npm dist-tag add @example/fixture@1.0.0 previous
npm deprecate '@example/fixture@1.x' 'Use 2.x'
npm view @example/fixture@previous deprecated
npm deprecate '@example/fixture@1.x' ''
npm dist-tag rm @example/fixture previous
npm unpublish @example/fixture@1.0.0
npm view @example/fixture versions
```

Confirm version 2.0.0 remains available. From a fresh cache, verify 1.0.0
and its tarball return 404. Check that a pull-only account cannot change
a tag and a publisher without delete permission cannot unpublish.

## Permissions and behavior

| Operation | Repository permissions |
| --- | --- |
| Read package metadata, tags and tarballs | Pull |
| Publish, edit a deprecation message or set a tag | Push |
| Remove a distribution tag | Push and delete |
| Remove one version of a multi-version package | Push and delete |
| Withdraw the whole package, including its final version | Delete |

CLI operations that first read metadata also require pull permission.
Deprecation messages are limited to 2,048 bytes and cannot include control
characters. Clearing the message removes the warning. Tag writes must select
an existing, published version. Use ordinary tag names such as `beta` or
`latest`. An npm metadata update carries the current `_rev`. A stale update
returns 409. Fetch the latest state before retrying. A single-version
withdrawal removes associated tags and, if needed, moves `latest` to the
highest remaining version.

Unpublishing changes the package index. Core checks this index before serving
a tarball. The npm CLI's final tarball DELETE acknowledges a version already
withdrawn from that index. The OCI manifests and bytes remain subject to
Harbor retention and quota accounting. A person with direct OCI access or
a local copy may still retrieve those bytes. For leaked credentials, revoke
them separately.

The index retains publication timestamps to reserve withdrawn version numbers.
Publish corrections under new versions. Removing `allow_delete` and restarting
Core disables further edits and preserves withdrawals. Before reverting to
a Core build without this feature, block affected routes or reconcile their
stored data. Older builds can serve a withdrawn tarball directly by its URL.
