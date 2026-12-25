# Package repositories in Portal

Open **Registry tools → Packages** to find the package clients available to
your account, copy a project-specific configuration and inspect stored
package metadata. A Harbor administrator must first enable the tab.

## Enable the tab

1. Use matching Core and Portal releases. Configure the [package gateway](../features/packages/README.md)
   and mount its configuration on each Core replica. Keep service credentials
   on Core. Review upstream access, project permissions and retention.
2. Set `"packages": true` in the mounted [Portal flags](README.md#enable-features).
   The default is off. Serve the UI and Core from the same HTTPS origin and
   route both `/api/cp/v1/packages` and `/api/cp/v1/pkg/` to Core.
3. Sign in as a user with repository pull access. Open a project first to
   prefill its name, or enter the exact project name and select **Find repositories**.
   If the project is missing or access is denied, check its ID and membership.
4. Choose an enabled format. **Copy** places just the displayed text on
   your clipboard. If your browser blocks this, select the text directly.
   Use a dedicated client profile and an account with the minimum permissions.
   The snippets contain no credentials. Supply them through a credential
   provider or a protected file, separately from the Portal login.

The client URL uses the browser's origin. Review it before using the
configuration. Choose a different registry alias or Maven server ID if
`harbor` is already in use, and update all accompanying commands.
The **Publish** instructions appear for writable protocols when the project
route allows publishing and the signed-in user has push permission. The
package client authenticates independently. Its permissions and Harbor's
read-only mode apply to each operation. Portal never publishes a package.

## Look up a package

Enter the exact package name or Nix store hash and choose **Look up**.
For versioned packages, use **Version** to select a release.
Check the selected version before copying a command.
Entries may be sorted as strings. The first entry is not necessarily the
newest release.

| Client | Example lookup | What to expect |
| --- | --- | --- |
| [Cargo](../features/packages/cargo.md) | `fixture` | Sparse registry configuration, version status, `cargo add` and `cargo install` examples. **More Cargo commands** shows search and owner lookup. A yanked version suppresses install commands. |
| [npm](../features/packages/npm.md) | `@group/fixture` | Path-scoped npmrc settings and a versioned install command. |
| [PyPI](../features/packages/pypi.md) | `demo-pkg` | Available distribution types for each version. **Download wheel** appears for an unrestricted generic Python 3 wheel. |
| Maven | `org.example:fixture` | Mirror configuration and artifact coordinates. The mirror example covers every repository. Use a dedicated settings file. The publish example assumes Maven Deploy Plugin 3.x. |
| [Go](../features/packages/sumdb.md) | `example.org/fixture` | Module proxy settings and a module download command. Configure checksum privacy for private modules before fetching them. |
| [Homebrew](../features/packages/homebrew.md) | `openssl@3` | Mirror settings, stable formula metadata and a command for the current bottle. Use trusted formulae. |
| Nix | `0123456789abcdfghijklmnpqrsvwxyz` | Store path, uncompressed NAR size in bytes and its SHA-256 digest in hexadecimal. |

For PyPI, Core counts source archives and wheels separately, excluding
yanked files. Portal offers the binary-only download command when a
`py3-none-any` or `py2.py3-none-any` wheel has no declared `Requires-Python`
constraint. Other wheels can be specific to an interpreter, ABI or
platform. Check compatibility in the target environment. Portal leaves
out the command for source-only releases, yanked versions and releases
with no distribution information. Review source archives in isolation
before building them.

For Nix, enter the 32 characters before the first hyphen in the store
object name. Omit the directory, the hyphen and any `.narinfo` extension.
Each hash selects a single local `.narinfo` record. Core checks the path
against the hash and parses the sizes and digests. It never downloads
the archive for this view. A metadata hit does not establish archive
availability or authenticity. Use Nix with trusted public keys to
verify signatures and contents. For a writable cache, set `STORE_PATH`
to the full signed store path before using the publish example.

For Cargo, changing **Version** requests the matching README again. Core
reads the locally stored crate, checks its integrity and returns available
UTF-8 README text up to 64 KiB. Portal presents plain text and never loads
images or links from a publisher's README. A cached index can
exist before a client downloads the crate. The README can be missing if the
archive is absent, exceeds 32 MiB compressed or has no eligible README. Inspect package
sources and dependencies before running install or build commands.

## Access and data boundaries

* Portal reads `GET /api/cp/v1/packages?project=demo`. For package
  metadata it adds `format` and `name`, with an optional `version` for
  Cargo. For example, use
  `/api/cp/v1/packages?project=demo&format=cargo&name=fixture&version=1.2.3`.
  Each PyPI version carries `pypi.source`, `pypi.wheel` and `pypi.generic_py3`
  flags describing the available files in that version's local index.
  Core checks the authenticated user, the project's current numeric ID
  and repository pull permission. Project robots use the separate package
  client interface. Hiding this tab leaves Core's permission checks and
  client routes in place.
* Only local metadata is shown. Hosted and [cached](../features/packages/cache.md)
  lookups do not traverse links or fetch packages from upstream. If cache
  data is absent or expired, use the approved client to retrieve the
  package, then repeat the lookup. External repositories provide
  setup instructions only. The detail view supports up to 4,096 versions.
* A 400 response means the selector is invalid. Check the format, name
  and version. A 404 can indicate disabled routes or missing local
  metadata. For a 503, check registry connectivity, stored metadata,
  storage robot scope and concurrent requests before retrying.

## Disposable test

On a test project, publish a crate with a README and two versions. Yank
one version and confirm the selector marks it. Check the README and
commands for both versions. As a project guest, confirm that publication
instructions disappear. Change to a private project outside the account's
grants and confirm that the previous package disappears and access fails.
Keep test credentials and package contents out of screenshots and logs.
