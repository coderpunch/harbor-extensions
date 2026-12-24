# Harbor Portal extensions

Use `ghcr.io/coderpunch/harbor-portal` with the same Coderpunch release as Core.
The image serves the upstream Angular bundles with a slim nginx runtime. It uses UID and GID 10000 and a local wget health check.
Its entry page loads same-origin CSS and JavaScript. The tools are off by default.

## Enable features

Mount a copy of [features.json](examples/features.json) read-only at
`/usr/share/nginx/html/cp/features.json`. Enable only the features you want.
The file is public. Never include credentials or workload identity bindings.
Mount this individual file, leaving the scripts in the same directory intact.

| Flag | Behavior |
| --- | --- |
| `branding` | Use the configured product name as the browser tab title. |
| `bookmarks` | Show Registry tools in the signed-in header and allow local favorites. |
| `workloadIdentity` | Show workload identity administration in Registry tools to system administrators. Requires the matching Core extension. |

Route `/cp/` to Portal and `/api/` to Core on the same host. Preserve Host
and browser origin headers. Keep the page, module and JSON assets accessible
through your proxy. Reload the page after changes. Disabling the UI does
not change registry permissions or turn off Core features.

## Brand the login screen and portal

Harbor reads its native [setting.json](examples/setting.json) separately from
the extension flags. Supply these individual, trusted, read-only files under
`/usr/share/nginx/html/`. The examples form a complete theme.

| Example | Destination |
| --- | --- |
| [setting.json](examples/setting.json) | `setting.json` |
| [Forge logo](examples/forge.svg) | `images/forge.svg` |
| [Login background](examples/forge-cover.svg) | `images/forge-cover.svg` |

Edit the product name, introduction, logo filename, login title, background
filename and light and dark header colors. Product logo and background
filenames are relative to the images directory. Use an asset you control.
Use new filenames when changing cached images. Harbor's technical version
and license information remain available.

## Save a view

Sign in, navigate to Projects, a project, repository or artifact and open
**Registry tools**. Enter a name, then select **Save current view**.

* Leave optional fields blank to save the page and supported URL filters.
  Transient Angular controls that do not appear in the URL are not captured.
* From a repository, supply a tag such as `stable` to follow it. Opening the
  bookmark resolves the current digest through Harbor before navigating.
* Use the filter field to run a Harbor API `q` query when opening a bookmark.
  It lists up to 100 projects on the Projects page, repositories within
  a project, or artifacts within a repository. For example, use `name=~demo`
  on the Projects page. Select a result to open it.

Each browser profile stores up to 100 bookmarks per Harbor origin and user ID.
Other users of the same browser may inspect local storage. Avoid confidential
filters or names. Bookmarks do not bypass Core authorization. Remove entries
individually or clear this origin's browser storage to delete all saved data.

## Manage federated accounts

As a system administrator, open **Registry tools** and **Workload identity**
to review the mounted bindings and test the current issuer keys. The panel
uses the same-origin admin API at `/api/cp/v1/identity`. Core checks the
administrator's session on every request.

1. Start from a dedicated project robot. For secretless creation, first
   configure the [Core prefix and rollout](../features/workload-identity/README.md).
2. Enter the project ID or open a project first. Choose **Find robots** then
   **Add binding**. The draft pins the robot ID and name and sets
   `federated_only` to true. Review this carefully for an existing account.
3. Complete issuer, signing key URL, audience, subject and required claim
   restrictions in the JSON editor. Use only public CA certificates.
4. **Validate** checks the draft in Core without making external requests.
   **Test keys** checks connectivity for an already mounted binding.
5. Choose **Validate and download**. Review the exported `bindings.json`,
   deploy it through the normal GitOps path and restart Core. The panel
   cannot write the running configuration. Closing it discards edits.

## Check and roll back

Run from the repository root using Node 20 or newer and Docker Buildx.

```sh
node --test portal/test/*.test.mjs
docker buildx build -f portal/Dockerfile --load -t harbor-portal-check .
```

Before deployment, check the logo and login screen while signed out. Verify
a saved view and a tag with ordinary project permissions. Confirm that only
a system administrator can see and validate bindings. Test the toolbar with
the configured Portal theme after upstream upgrades.

To roll back, remove the feature and branding mounts and use the matching
official Portal image. Roll back Core separately if needed.

### Optional browser check

The [browser check](test/browser.mjs) loads the compiled Portal from an
extracted image in Chromium. It intercepts HTTP requests, substitutes sample
branding and simulates Core API responses. It exercises the visible controls,
saved views, tag links, administrator-only binding editor, JSON download,
signed-out login page and disabled settings. This check uses no real account.
Install Chromium locally and set `CHROMIUM_PATH` to its executable.

```sh
test_dir=$(mktemp -d)
container=$(docker create harbor-portal-check)
docker cp "$container:/usr/share/nginx/html" "$test_dir/html"
docker rm "$container"
npm install --prefix "$test_dir" --ignore-scripts --no-audit --no-fund playwright-core@1.66.1
NODE_PATH="$test_dir/node_modules" CHROMIUM_PATH="$CHROMIUM_PATH" \
  node portal/test/browser.mjs "$test_dir/html"
```
