# Replicate linked Harbor projects

Use [replicate.py](replicate.py) to copy selected, tagged OCI images between
Harbor projects. A preview lists the exact source and destination, tags,
digests and collisions. Applying the preview checks the live state again,
copies content by SHA-256 digest, verifies the destination bytes and creates
only missing tags. The CLI is independent of Harbor's replication scheduler.

Choose one of three modes. Suppose `delivery` links to `approved`.
Both own different images called `team/app:latest`. Only `approved` owns
`team/app:beta`.

| Mode | Destination | Result with both projects inventoried |
| --- | --- | --- |
| `local` | One project | Only `delivery`'s own `latest` is copied. |
| `linked` | One distinct project for every source | Both versions of `latest` are kept in separate projects. The copy of `approved` also gets `beta`. |
| `flattened` | One project | The local `latest` wins. The destination also gets `beta` from `approved`. The losing `latest` appears under `shadowed` in the preview. |

The lookup order follows the [Core graph](../../features/linked-projects/README.md)
depth first. The first occurrence of a shared project wins. The CLI never
creates or changes projects, links, policies, credentials or quotas. In
linked mode, set up any desired links at the destination separately, using
the new project names. In flattened mode, users of one destination project
can read content that originally required access to several projects. Review
the destination membership, robot grants and retention policies first.

## Prepare the endpoints

1. Use Python 3.11 or newer on Linux. The CLI uses the standard library.
   Install it in a trusted location with [registry.py](registry.py) alongside.
   Use HTTPS origins without subpaths or embedded credentials. Supply a
   trusted PEM bundle with `--source-ca` or `--target-ca` for a private CA.
   The default is the system trust store. The client never follows HTTP
   redirects. Configure both registries to serve blobs directly.
2. Create private, non-proxy destination projects. Prefer empty projects
   without existing links. A new local tag can hide a tag that was previously
   visible through a link. Keep source and target projects disjoint, including
   when using DNS aliases. Keep project permissions, names, links and writes
   stable during the run. This utility does not hold a server-side lock.
3. Grant the source identity read access to projects, repositories, artifacts
   and tags, including repository pull on **every** reachable project. Use a
   separate target identity with project and artifact read, pull, push and
   tag creation on the destination projects. The isolated trial uses Guest
   at source and Developer at target.
4. Place credentials in two operator-owned regular JSON files, mode 0600
   or 0400. Each contains only the string fields `username` and `password`.
   Use a secret manager to populate the files. Keep them, the temporary
   directory and the resulting plans private. Plans include account names
   and private artifact metadata. They contain no passwords or tokens.
5. Supply the effective links configuration with `--links` for linked and
   flattened mode. Include any live override. For each selected repository,
   the source must issue a Coderpunch pull-only token whose linked project IDs
   agree with that order. The CLI rejects incomplete grants or a different
   order. The source Harbor server authenticates the token and enforces
   permissions. In flattened mode the chosen tag and bytes must also be
   readable through the root project. A proxy-cache leaf is allowed in this
   mode for previously cached content. Other modes require ordinary projects.

## Review and apply

Run from this directory. This Bash example previews an explicit selection
and stores the plan in a new private directory.

```bash
set -euo pipefail
umask 077
review=$(mktemp -d)
base=(python3 -I -B replicate.py
  --source https://east.example.org --target https://west.example.org
  --source-auth /run/secrets/east.json --target-auth /run/secrets/west.json
  --project delivery)
args=("${base[@]}" --links /etc/harbor/links.json
  --mode flattened --destination combined
  --repository team/app --tag latest --tag beta)
"${args[@]}" > "$review/plan.json"
cat "$review/plan.json"
```

Inspect the origins, accounts, CA fingerprints, project IDs, link order,
selection, each digest and each losing tag. A `copy` action stages the
artifact and creates a tag. A `verify` action reads back an existing copy
without changing it. A conflicting local destination tag stops the entire
preview. Preview requests can produce read audit records and update pull
times. They never upload content or create tags.

After approval, use the exact same arguments and the reviewed fingerprint.

```bash
approval=$(jq -er '.approval' "$review/plan.json")
"${args[@]}" --apply "$approval" > "$review/result.json"
jq -e '.dry_run == false' "$review/result.json"
```

The fingerprint binds the plan contents. Reviewers still need a
trusted channel to authenticate the approval. Protect the
reviewed plan from modification. Never auto-approve a new preview on drift.

To retain projects separately or copy only the root, adapt the same
preview and review steps with these argument arrays.

```bash
args=("${base[@]}" --mode linked --links /etc/harbor/links.json
  --map delivery=primary --map approved=review
  --all-repositories --all-tags)

args=("${base[@]}" --mode local --destination direct
  --repository team/app --all-tags)
```

Repeat `--repository` and `--tag` for explicit selections. Every requested
tag must exist in the selected scope for every requested repository. For
a repository with different tags use `--all-tags`. A full tagged inventory
uses both `--all-repositories` and `--all-tags` and skips empty repositories.
Use explicit selections for large installations. The plan allows 1,024
source project, repository and tag combinations. Each paginated inventory
is limited to 4,096 records.

## Integrity and recovery

* The tool accepts OCI images and indexes and Docker schema 2 manifests and
  lists with SHA-256 descriptors. It walks every platform, validates bytes
  and stages children before parents. External blob URLs, embedded data and
  redirects are rejected. Detached referrers, untagged roots, attached
  scanner state, links and policies are outside the copy. Verify required
  signatures and SBOMs independently before exposing a target to consumers.
* The limits are 8 MiB per manifest or API response, 8 GiB per blob, eight
  levels below the root and 4,096 child descriptors per tag. Keep enough
  private temporary disk for one full blob. Connections have a 60-second
  socket timeout. On credential or token expiry, inspect and re-plan.
* Manifest writes use digest references only. Harbor's tag creation API
  refuses concurrent conflicting creates. The CLI checks the destination
  manifest, config and layers before a new tag, then checks the published
  tag through the Harbor and registry APIs. A failure may leave untagged
  data, an unfinished upload or previously completed tags. Review the
  destination, resolve the cause and preview again. No object is deleted
  automatically. Preserve native content policies even when they block a
  verification read.

## Tests

Run `./test.sh` offline. The [live test](live.py) uses generated credentials
and a disposable loopback Core, PostgreSQL, Redis and Distribution. Prepare
the [regression environment](../regression/README.md) first, then run from
the repository root.

```bash
scripts/run-regression.sh "$trial" linked
```
