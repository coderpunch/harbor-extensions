# Linked projects

Pull images from multiple Harbor projects using a single path. A push,
delete or upload probe with push scope still targets the requested project.

For example, an authenticated pull of `delivery/team/app:release` with
the following configuration searches `delivery`, `approved`, `cache`, then
`shared`. Each lookup keeps the repository suffix `team/app`. The first
matching artifact wins.

```json
{
  "projects": {
    "delivery": ["approved", "shared"],
    "approved": ["cache"]
  }
}
```

## Configure Core

1. Create the projects and grant the caller repository pull permission
   on every project along each allowed path. Only a final destination
   may be a proxy cache.
2. Use the graph above or [the direct link example](examples/links.json).
   Each array contains 1–16 distinct targets in priority order. Core rejects
   cycles, paths longer than four links, and more than 32 expanded links
   from any starting project. A shared branch counts once per incoming
   path toward that limit. The JSON size limit is 1 MiB.
3. For startup configuration, mount the file read-only on every Core
   replica and set `HARBOR_LINKED_PROJECTS_CONFIG` to its absolute path.
   Restart all replicas with the same configuration. An unreadable or
   invalid file stops startup. Without a file, the default graph is empty.
4. Alternatively, an administrator can supply a live override with the same
   JSON format. It replaces the startup graph for token issuance and reads.
   Set `{"projects":{}}` to disable links. To restore the initial links, save the
   original startup graph through the same panel. Restrict edits to trusted administrators since order
   determines which digest a tag selects.
5. Request a fresh bearer token and pull a tag that exists only downstream.

```sh
docker login harbor.example.org
docker pull harbor.example.org/delivery/team/app:release
```

## Permissions and lookup

* Search is depth-first in configured order. A denied project excludes
  the entire branch. A project reachable via multiple authorized paths
  uses the first path, including its policies. The search never retries
  a denied artifact through another path.
* The token service signs repository-specific grants containing the
  numeric IDs of the source and each reachable project the caller can
  pull. A token for `delivery/team/app` cannot directly pull
  `approved/team/app`. Core walks the active graph again for each read.
  Every project along the route must match a signed ID. Recreating a
  project changes its ID. Removing a link affects existing tokens
  immediately. User permission changes follow Harbor's normal token expiry.
* Only authenticated registry bearer tokens requested with exclusively
  `pull` scopes qualify, up to 16 repositories per request. Anonymous
  requests, direct Basic authentication and tokens without grants use
  ordinary Harbor behavior.
* A missing project or indeterminate lookup prevents grants for that
  source. During linked reads, unexpected backend errors stop lookup.
  Only a definitive content miss advances to the next eligible repository.
* The registry resolves manifests, tags, blobs and referrers. Tag lists
  merge readable projects, deduplicate and paginate. Referrers come from
  the first repository holding the subject. Manifest GET and HEAD requests
  pin the resolved digest and enforce Harbor content trust, vulnerability
  prevention and Coderpunch scan rules at every project along the path.
* The catalog, management API, Portal artifact views and replication jobs
  continue to show each project's own content.

## Proxy cache destinations

Links read **already cached content only**. Warm a cache by pulling directly
from its native Harbor project with an authorized account. Use the exact
cached path, including `library/` where applicable. Linked reads apply the
cache's repository filter to the suffix, including tag lists, blob HEAD
requests and referrers. The link never contacts the upstream registry or
uses its credentials. Cache misses can fall through to a lower priority
project. The cache may contain an older digest until refreshed directly.

## Acceptance checks

In an isolated installation, pull by tag and digest, verify layers and
referrers, then publish a different digest at the local tag and confirm
it wins. Verify an account missing permission on the intermediate
project cannot fetch the cache through that branch. Require signatures
or a fresh scan in that intermediate project and verify that a noncompliant
manifest is denied, even if a different project has the tag. Narrow the
cache filter and verify the excluded repository disappears. Delete a test
tag in the source and verify the destination tag remains intact.
