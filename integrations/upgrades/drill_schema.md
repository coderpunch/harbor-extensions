# Rehearse stock Harbor upgrades and cold database recovery

The [SQL drill](drill_schema.py) exercises every supported starting schema.
The optional [Core drill](drill_core.py) tests one real upstream Core binary
against a candidate on retained PostgreSQL data. Both use disposable
services and generated credentials. Neither procedure accesses an existing
database or cluster.

Use a disposable Linux amd64 system, a non-root account, Python 3.11+ and
PostgreSQL 16. Put `initdb`, `pg_ctl`, `psql`, `pg_dump` and `pg_restore` on
`PATH`. Start in `integrations/upgrades`. For both drills, use a trusted
checkout and host. Disconnect external networking before running binaries.

## Prepare the SQL

The signed Core artifact includes the target migrations at
`/harbor/migrations/postgresql`. Use that directory after extraction or the
same directory from the verified upstream source. Here is how to retrieve
the source inputs before going offline.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git clone --depth=1 --single-branch --branch v2.16.0 --filter=blob:none --sparse \
  https://github.com/goharbor/harbor.git "$work/harbor"
git -C "$work/harbor" sparse-checkout set make/migrations/postgresql
test "$(git -C "$work/harbor" rev-parse HEAD)" = e69b1bfab9c945cdbddf74d04d19200011108af0
migrations="$work/harbor/make/migrations/postgresql"
```

## Run the SQL drill offline

```bash
export PATH="/usr/lib/postgresql/16/bin:$PATH"
python3 -I -B drill_schema.py --target "$migrations"
```

The drill verifies the sorted filenames and SHA-256 digests of the target
and each starting set of `*.up.sql` scripts. The first 37 and 38 scripts are
byte-identical to the schema 180 and 181 release histories, respectively.
Use `--schema 180`, `--schema 181` or `--schema 190` to check one starting
point. An optional `--source` accepts the absolute path to a separate source
migration directory and defaults to schema 181 when used alone.

| Starting schema | Historical files | Change applied to the seeded database |
| --- | --- | --- |
| 180 | 37 | [181](https://github.com/goharbor/harbor/blob/e69b1bfab9c945cdbddf74d04d19200011108af0/make/migrations/postgresql/0181_2.15.3_schema.up.sql) widens three columns, then 190 |
| 181 | 38 | [190](https://github.com/goharbor/harbor/blob/e69b1bfab9c945cdbddf74d04d19200011108af0/make/migrations/postgresql/0190_2.16.0_schema.up.sql) updates roles, registry credentials, robot columns and indexes |
| 190 | 39 | No schema transition during stock 2.16.0 adoption |

Each path prints three PASS lines. The script uses private Unix sockets,
fresh client settings and temporary directories. It stops the servers and
cleans up dumps after normal exit or handled errors.

1. Load the starting schema, seed 16 tables and dump the data. Reject a
   dirty ledger. For older schemas, reject mismatched column types, role
   conflicts, orphan membership and an SBOM that cannot convert to JSONB.
2. Apply outstanding SQL and check the resulting schema, role constraints,
   indexes and default artifact origin. Compare the original data. The
   release probes use a restricted role in read-only transactions.
3. Restore the dump to an empty PostgreSQL instance. Check the original
   database schema and data again.

## Exercise the real Core binaries

Use a private disposable VM. Install Redis, OpenSSL, `createdb`, Requests,
PyJWT and cryptography as well as the SQL drill prerequisites. Use the
[stock matrix](migration.md#compatibility) to select a source. Acquire
the Linux amd64 `/harbor/harbor_core` binary from its
[pinned official image](upstream-pins.json). Obtain the candidate binary
from a [verified Core archive](../../signing/README.md) or a trusted local
build. The drill checks the upstream binary against the SHA-256 of the
reviewed image contents. You must verify the candidate independently.

For example, on a preparation host with Bash, Docker and jq, extract the
upstream binary without starting the image. Use a private directory, remove
the stopped container and transfer the file to the isolated test system.

```bash
(
  set -euo pipefail
  version=2.15.5
  digest=$(jq -er --arg v "$version" '.[$v].core' upstream-pins.json)
  id=$(docker create --network none --platform linux/amd64 "docker.io/goharbor/harbor-core@$digest")
  trap 'docker rm -v "$id" >/dev/null' EXIT
  docker cp "$id:/harbor/harbor_core" "$work/stock"
)
```

With the absolute file paths in `STOCK_CORE` and `CANDIDATE_CORE` and the
target SQL directory in `migrations`, run this command in the isolated VM.

```bash
python3 -I -B drill_core.py --stock "$STOCK_CORE" \
  --core "$CANDIDATE_CORE" --migrations "$migrations"
```

The drill starts Core, PostgreSQL and Redis on loopback. It creates a user,
private project and developer membership over HTTPS, checks anonymous
denial and stops Core before taking a dump. The candidate then starts on
the existing database and must preserve login, IDs, permissions and
privacy. Finally the original binary starts on a separate restored database
with fresh Redis state. It must pass the same checks and the original
schema probe. Repeat for each required stock release.

These single-process tests do not exercise simultaneous old and new
replicas, Helm writes, public ingress, object storage or production sizing.
Rehearse on a restored copy of your site before approval. The separate
[backup and recovery procedure](../availability/backup.md) produces the
site-specific recovery receipt required by the transition tool.

## Rehearse the reader route

For stock 2.15, prepare the same binaries, SQL inputs and isolated account
as above. Add the [regional drill dependencies](../availability/README.md#regional-drills)
including Linux Distribution, BIND 9.18, `named`, `tsig-keygen`, `dig`,
`nsupdate` and PyYAML. Use a private VM with external networking disabled,
a writable temporary directory and loopback enabled. No production DNS
configuration, Kubernetes credentials or live registry is needed.

```bash
python3 -I -B -u drill_reads.py --stock "$STOCK_CORE" \
  --core "$CANDIDATE_CORE" --migrations "$migrations"
```

The [reader exercise](drill_reads.py) starts two independent local Harbor
stacks, a private signed DNS zone and a continuous test client. Each pull
resolves the authoritative alias, pins the chosen site for that pull,
obtains fresh grants, checks anonymous denial and verifies the private
manifest and blobs. The trial stops the original Core, verifies pulls
while it is offline and starts the target Core on the original database.
A simulated certificate mismatch tests reader rollback. A second handback
must succeed with both write fences intact. The final JSON reports pull
counts, denial checks, schema versions, candidate hash and maximum observed
pull time.

Loopback adapters map the signed CNAME to temporary TLS endpoints.
The test uses auxiliary health responders and avoids resolver caches.
It does not test public DNS propagation, real client retries, live load
balancers, storage replication or Kubernetes changes.
