# Rehearse the 2.15.5 → 2.16.0 database change

Use [drill_schema.py](drill_schema.py) to exercise the SQL probes used by
[migrate.py](migrate.py) against the two Harbor releases. It runs entirely
on an unprivileged Linux account with Python 3.11+ and PostgreSQL 16. No
existing database, database password or cluster configuration is required.

## Prepare the migration directories

Use Git to obtain the two official Harbor source revisions, or use previously
verified local checkouts of the same commits. The following Bash commands
download the SQL inputs into temporary directories. Run from
`integrations/upgrades`.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for version in v2.15.5 v2.16.0; do
  git clone --depth=1 --single-branch --branch "$version" --filter=blob:none --sparse \
    https://github.com/goharbor/harbor.git "$work/$version"
  git -C "$work/$version" sparse-checkout set make/migrations/postgresql
done
test "$(git -C "$work/v2.15.5" rev-parse HEAD)" = 8c17ef6ede52bf95c8b98c530d5d50cb315a134d
test "$(git -C "$work/v2.16.0" rev-parse HEAD)" = e69b1bfab9c945cdbddf74d04d19200011108af0
```

## Run the drill offline

Continue in the same shell. Adjust the PostgreSQL binary directory if needed.
Use a trusted toolchain with `initdb`, `pg_ctl`, `psql`, `pg_dump` and
`pg_restore` on `PATH`.

```bash
export PATH="/usr/lib/postgresql/16/bin:$PATH"
python3 -I -B drill_schema.py \
  --source "$work/v2.15.5/make/migrations/postgresql" \
  --target "$work/v2.16.0/make/migrations/postgresql"
```

`--source` is optional. With just `--target`, the drill uses all up
migrations except `0190_2.16.0_schema.up.sql` as the original 2.15.5
inputs. All 38 files are byte-identical across these two versions.

On the 2.15 maintenance branch, [candidate preparation](../../scripts/prepare-regression.sh)
uses the packaged 2.15.5 migrations as the source. It copies the up migrations
into a separate directory and adds the pinned 2.16.0 migration before the
[isolated rehearsal](../../scripts/run-regression.sh). The 2.15.5 Core and
its packaged migration directory stay at schema 181.

The script verifies the names and SHA-256 checksums of both sets of
`*.up.sql` files before starting PostgreSQL. Each manifest hashes the sorted
output format of `sha256sum *.up.sql` with bytewise filename ordering.
The drill uses a private directory under `/tmp`, Unix sockets only and a
fresh client environment. It stops each server and cleans up the test
clusters and dump on normal exit or a handled error.

A successful run prints three PASS lines.

1. **Source and backup.** Apply all 38 scripts through schema 181, insert a
   synthetic project, user, grants, robot, registry, quota, tagged artifact,
   accessory and SBOM, then dump the database. The preflight must reject a
   dirty migration, case-insensitive role collision, orphan membership and an
   SBOM that cannot convert to JSONB.
2. **Upgrade.** Apply the single new [schema 190 migration](https://github.com/goharbor/harbor/blob/e69b1bfab9c945cdbddf74d04d19200011108af0/make/migrations/postgresql/0190_2.16.0_schema.up.sql).
   Check the new indexes and column types, role constraints, built-in roles
   and default accessory origin. Compare the preexisting data across 16
   tables. Both release probes run in read-only transactions as a restricted
   role with `search_path=pg_catalog`.
3. **Restore.** Start a second empty PostgreSQL cluster, restore the source
   dump and verify schema 181 and the original rows again.

The drill simulates Harbor's migration ledger and executes each pinned SQL
file directly. It does not run Core, Helm or a production upgrade. Synthetic
data cannot establish migration duration or compatibility with your site.
Rehearse the migration on a restored copy of your own data before approval.
The separate [backup and recovery procedure](../availability/backup.md)
produces the site-specific restore receipt required by the upgrade tool.
