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
| `branding` | Use the configured title and any published branding overrides. |
| `saml` | Show **Sign in with SAML** above the local form when [Core SAML](../features/web-saml/README.md) is available over HTTPS. |
| `bookmarks` | Show Registry tools in the signed-in header and allow local favorites. |
| `organizations` | Show the organization directory, project policy, quotas and member roles to system administrators and authorized delegates. Requires `HARBOR_ORGANIZATIONS=true`. |
| `packages` | Let signed-in users [inspect package details and setup instructions](packages.md) for eligible repositories they can read. |
| `reports` | Show scan coverage, project policies and findings to system administrators. Requires `HARBOR_SECURITY_REPORTS=true`. |
| `workloadIdentity` | Show the system administrator binding editor and [delegated project robot controls](identity.md). Requires the matching Core extension. |
| `administration` | Show the **Features** tab to system administrators and read Portal preferences from Core. Requires the matching Core feature management API. |

Route `/cp/` to Portal and `/api/` to Core on the same host. Preserve Host
and browser origin headers. Keep the page, module and JSON assets accessible
through your proxy. Reload the page after changes. Disabling the UI does
not change registry permissions or turn off Core features.

## Add SAML to the sign-in page

1. Complete [Core's SAML setup](../features/web-saml/README.md) for the HTTPS
   registry origin. Use database authentication and keep local administrator
   access available. Route `/c/` on the Portal host to the matching Core.
2. Set `"saml": true` in the mounted `/cp/features.json` file. This switch
   works independently of branding and administration. Keep identity
   provider configuration and account mappings in Core.
3. Visit `/account/sign-in` in a fresh browser session. Portal checks
   `GET /c/saml/status` when the local form appears. Only a response with
   `"enabled": true` adds the link. If the status check fails, the local
   form remains available. Reload the page after correcting the configuration.
4. Select **Sign in with SAML**. The browser navigates to `/c/login/saml`
   on the same host. It leaves local credentials and URL parameters behind.
   Sign in through the configured provider and check the account and its
   project access on the Projects page.

Harbor logout ends the Harbor session. The provider session can remain
active. On a shared device, sign out of the provider as well. To hide the
link, set the mounted flag to false and reload. Disable SAML in Core to
stop new SAML logins.

## Manage registry features

Deploy matching Core and Portal builds. Enable `HARBOR_FEATURE_MANAGEMENT=true`
on Core and set `administration` to true in the mounted Portal flags.
For the example's initial preferences, set the following additional Core
environment variable on every replica.

```sh
HARBOR_PORTAL_DEFAULTS='{"branding":true,"bookmarks":true,"workloadIdentity":true}'
```

With administration enabled, Portal reads the three public preferences
from `GET /api/cp/v1/portal` on page load. Core defaults each preference to
false unless configured. The mounted flags serve as fallback if the API is
unavailable. The deployment controls the saml, administration, organizations, packages
and reports flags. A published theme overrides individual fields of the mounted theme
when branding is enabled. Keep secrets out of public theme values.

Sign in as a Harbor system administrator and open **Registry tools → Features**.
With only administration enabled, the controls open directly. The management
API at `/api/cp/v1/features` requires administrator access. Read-only mode
shows current settings and hides mutation controls.

* **Controls** shows the effective state. Select a switch, review its effect
  and confirm to apply it. Deployment-managed settings and features that
  still need configuration display their status. Reload open Portal pages
  after changing a public preference.
* **Branding** lets you preview and publish public text, colors and image paths
  under `/images/`. Upload assets separately. Reload the sign-in page and
  check light and dark modes. **Restore defaults** removes the overrides.
* **Package routes** pauses or resumes individual mounted routes. For a
  caching route, set freshness in seconds or use the deployment default.
  Changing the upstream URL, permissions or credentials requires deployment.
* **History** shows up to 50 recent settings changes when Core can read its
  change journal. Organization changes use a separate database history.
* **Project links** edits the full set of [ranked pull paths](../features/linked-projects/README.md).
  Add a source and 1–16 distinct hosted destinations. Use the arrow controls
  to reorder them. **Save links** enables lookup when there are links.
  Removing all sources and saving disables lookup. Review the full list
  before confirming because a different rank can change the selected digest.
* **Transfers** lists operator-provisioned SFTP export, SFTP import and
  model sync profiles. Review the source, revision and destination before
  **Run now**. Verify the SFTP endpoint separately with the operator. Core
  rejects new submissions when the [reviewed profile](../features/transfers/README.md#api-approval)
  has changed. Refresh and check the replacement before confirming again.
  To schedule a daily transfer at 02:30 UTC enter
  `0 30 2 * * *` and choose **Save schedule**. The seconds field must be zero.
  **Stop schedule** removes the recurring schedule before you replace it.
  **Cancel job** requests cancellation of the latest pending or running
  manual transfer. Neither action removes data already transferred.
  **Refresh** shows manual job and schedule status separately. A scheduled
  job alone does not confirm the latest transfer succeeded.

Each confirmed change includes the revision used to load the settings.
If another administrator saved first, refresh and review the current state
before editing again. Refreshing and successful writes replace unsaved edits
in the Features tab. If a request times out, check the current state and
Jobservice before retrying, especially for transfers.

## Delegate project administration

Read the [organization guide](../features/organizations/README.md) before
enabling organization management. Open **Registry tools → Organizations**.
As a system administrator, select **New organization**, set a shared storage
budget in GiB and assign eligible private projects. Enter the usernames
and IDs of approved accounts. Select **No access** to make an account
available for a later role assignment. Review every grant before confirming.

A delegated administrator can reallocate that budget and assign non-admin
roles to approved accounts. Project membership and quota changes affect
the native registry. Check access using newly issued credentials. A stale
revision requires a reload and review of the new state.

### Add a private proxy cache

Wait until all Core replicas support proxy enrollment. In **Organizations**,
a system administrator can choose **Add project** and enter the project's
name, ID and quota. For a proxy cache, copy the existing `registry_id` from
`GET /api/v2.0/projects/{project_id}` into **Proxy registry ID**. Leave that
field empty for a hosted project. Core checks that the registry matches the
project. Administrators and delegates can inspect a saved binding.

Review who can pull from the upstream through the cache before granting
access. Harbor locks the upstream URL and repository filters while the
project belongs to the organization. If Cosign or severity checks apply,
verify that the required images are already cached and pass those checks.
Test access with an ordinary member after saving.

### Grant group access and allow project robots

In **Organizations**, system administrators can assign a registered LDAP,
HTTP or OIDC group to a non-administrator role. Verify the group ID, name
and provider. Check the inherited access of group members before saving.
Delegates can inspect group assignments. A membership change can affect
every project under that organization.

Leave **Allow project robots** off unless the project needs its own
automation. When enabled, Harbor's project permissions govern robot
management. Remove the project's visible robots before turning the option
off, releasing that project or deleting its organization. Finish updating
all Core replicas before granting these new permissions.

### Inherit security settings across projects

In **Registry tools → Organizations**, open an organization and find
**Inherited project policy**. Core must advertise policy support. A system
administrator can set these rules for every current and future project in
the organization. Delegates can inspect them while editing quotas or roles.

| Control | Before enabling it |
| --- | --- |
| **Scan images on push** | Configure a compatible scanner and scan existing images separately. |
| **Generate SBOMs on push** | Verify the scanner supports generating software bills of materials. |
| **Require Cosign signatures** | Sign existing images before enforcing the rule. Harbor checks for a signature. Verify trusted signers separately through [admission policy](../deploy/policy/README.md). |
| **Block pulls at or above** | Choose the lowest vulnerability severity to block. Check scanner connectivity and CVE allowlists. Harbor can deny unscanned images and skip artifacts it cannot scan. |

Choose **Review changes** and check the rules before confirming. Stricter
project settings remain in effect. Verify both a permitted and a denied
pull with a regular account. To release an inherited requirement, clear
its checkbox or select **Use project settings** for the severity. Review
and confirm again. Removing a project also restores its previous settings
for the inherited controls. Review the [organization rollback procedure](../features/organizations/README.md)
before reverting Core.

## Review scan coverage

Open **Registry tools → Reports** as a system administrator. Select a project
or, when configured, an organization. Check missing, pending, failed and
stale scans before interpreting the finding count. Expand **Project controls
and scan coverage** to inspect scanner and pull settings. Select a severity
to filter findings and follow a digest to the artifact.

**Coverage CSV** includes the scan state of each image. **CSV · all matches**
exports matching findings. Each CSV is limited to 10,000 rows. **JSON · this
page** saves the displayed page and filters. Protect exported data as registry
inventory. See [report semantics](../features/reporting/README.md) for scope,
freshness and limits. These results alone cannot establish compliance.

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
   **Add binding**. With `allow_system_robots` enabled in Core, choose
   **Find system robots** to search across projects instead. Check every
   project grant and confirm the robot can lose password access. The draft pins the robot ID and name and sets
   `federated_only` to true. Review this carefully for an existing account.
3. Choose **Issuer and claims → Edit trust** to set the issuer, audience,
   subject, key source and conditions for one binding. Choose **Apply to
   draft** and check the JSON. The [workload identity guide](identity.md)
   covers offline keys, discovery, nested claims and project delegation.
   Keep registry-only access unless the workload needs Harbor REST calls.
   To allow those calls, set `api_access` and `federated_only` to true and
   configure the same issuer trust in Core. Check the **REST API enabled**
   label and review the robot's native permissions before saving.
4. **Validate** checks the draft in Core without making external requests.
   **Test keys** checks the active online or offline key source.
5. **Pause in draft** sets a binding's `disabled` field. Pausing prevents new
   exchanges and new workload REST calls while preserving static login
   restrictions. Review the JSON.
6. Choose **Validate and download** for GitOps. Review the exported
   `bindings.json`, deploy it and restart Core. Closing the panel discards
   unsaved edits.

When management is writable and Core has a mounted identity policy, **Save
live bindings** validates the complete draft against the mounted trust
settings before asking for confirmation. Keep the same secretless prefix
and existing static login restrictions. Use only mounted issuer trust,
including key source, signing algorithm, CA, audience and inherited rules.
A conflicting revision discards the stale draft and reloads the current
bindings. Review and reapply edits to that version. Saving bindings leaves the separate
sign-in switch unchanged.

## Check and roll back

Run from the repository root using Node 20 or newer and Docker Buildx.

```sh
node --test portal/test/*.test.mjs
docker buildx build -f portal/Dockerfile --load -t harbor-portal-check .
```

Before deployment, check the logo and login screen while signed out. Verify
a saved view and a tag with ordinary project permissions. Confirm that only
a system administrator can see and validate the complete policy. If delegation
is enabled, test the [project access boundaries](identity.md#verify-access).
Test the toolbar with the configured Portal theme after upstream upgrades.

Before rollback, stop any unwanted schedules and review saved settings in Core.
Before reverting Core to cp.8, use **Restore defaults** for any live theme and
**Reset route overrides** to clear new settings, including retired routes.
Follow the individual Core rollback guides for organizations and system
robots. A Portal rollback alone leaves registry restrictions in place.
To roll back Portal, remove the feature and branding mounts and use the matching
official Portal image. Roll back Core separately if needed.

### Optional browser check

The [browser check](test/browser.mjs) loads the compiled Portal from an
extracted image in Chromium. It intercepts HTTP requests, substitutes sample
branding and simulates Core API responses. It exercises the visible controls,
saved views, tag links, administrator-only binding editor, JSON download,
live save conflicts, system robot lookup, theme overrides, package controls,
change history, feature switches, ranked links, transfer schedules,
read-only mode, signed-out login page and disabled settings. This check uses no real account.
Install Chromium locally and set `CHROMIUM_PATH` to its executable.

```sh
test_dir=$(mktemp -d)
container=$(docker create harbor-portal-check)
docker cp "$container:/usr/share/nginx/html" "$test_dir/html"
docker rm "$container"
npm install --prefix "$test_dir" --ignore-scripts --no-audit --no-fund playwright-core@1.66.1
NODE_PATH="$test_dir/node_modules" CHROMIUM_PATH="$CHROMIUM_PATH" \
  node portal/test/browser.mjs "$test_dir/html"
NODE_PATH="$test_dir/node_modules" CHROMIUM_PATH="$CHROMIUM_PATH" \
  node --test --test-concurrency=1 portal/test/*.test.mjs
```

The second command with Chromium runs the isolated organization editor
and report scenarios, including policy changes and read-only access,
using simulated API responses.
