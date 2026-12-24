# Linked projects

Give authenticated clients one pull path across several local Harbor projects.
For example, a pull of `delivery/team/app:release` first checks that repository,
then `approved/team/app:release`, then `shared/team/app:release`. A push or delete
through `delivery` always targets `delivery`.

## Configure Core

1. Create the source and destination projects in Harbor. Grant the caller
   repository pull permission on the source and each allowed destination.
2. Copy [the example](examples/links.json) and replace the project names.
   Each source maps to a ranked array of 1–16 distinct, direct destinations.
   List every destination explicitly. A destination's own links are ignored.
3. Mount the file read-only on every Core replica and set
   `HARBOR_LINKED_PROJECTS_CONFIG` to its absolute path. Restart all replicas
   with the same configuration. A missing or malformed file stops startup.
4. Sign in and request a new pull token. Test the ranked lookup with a tag
   that exists only in the second project.

```sh
docker login harbor.example.org
docker pull harbor.example.org/delivery/team/app:release
```

To disable the feature, remove the environment variable and restart Core.
No database migration or content copy is involved.

## Permissions and lookup

* The token service checks both projects' pull permissions and signs an
  extra claim scoped to the requested repository and numeric project IDs.
  A token for `delivery/team/app` does not grant direct access to
  `approved/team/app`. Removing a link from the active configuration
  disables it even for existing tokens. Changes to user permissions follow
  Harbor's normal token expiry. A re-created project gets a different ID.
* Only authenticated registry bearer tokens requested with exclusively
  `pull` scopes qualify, up to 16 repositories per request. Anonymous
  requests, direct Basic authentication, upload probes using push scopes
  and tokens issued before activation retain Harbor's ordinary behavior.
* Only hosted projects qualify. A missing project, a proxy-cache project or
  a project lookup failure prevents issuing linked grants for that source.
  All configured destinations must exist. Unauthorized destinations are
  excluded from the search.
* The registry resolves manifests, tags, blobs and referrers against the
  same repository suffix. Tag lists merge readable projects, deduplicate
  and paginate. Referrers come from the first repository holding the
  subject. Manifest lookup pins the resolved digest and applies the source
  and destination content trust and vulnerability rules. Denials and
  unexpected backend errors stop lookup. Only missing content advances
  to the next eligible project.
* Pulls use the registry API. The catalog, Harbor Portal, management API
  and replication jobs continue to reflect each project's own content.
  Control link order through the mounted file. Restrict edits to trusted
  administrators because priority affects which artifact a tag resolves to.

## Acceptance checks

In an isolated installation, pull by tag and digest, verify layers and
referrers, then publish a different digest at the same local tag and confirm
it wins. Verify an account missing destination permissions cannot fetch
linked content. Require signatures in the source and confirm an unsigned
destination manifest is denied. Delete a test tag in the source and verify
the original destination tag remains intact.
