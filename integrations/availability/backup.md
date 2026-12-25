# Encrypted Harbor backups and recovery drills

For automatic fencing, live filesystem or versioned S3 staging and
scheduled isolated restore checks, follow the [coordinated capture guide](capture.md).
This page describes manually prepared backups and explicit restore targets.

Use `backup.py create` during a maintenance window on a fenced site. It
captures a logical PostgreSQL dump, the complete mounted registry v2 tree
and an operator-prepared configuration directory. The capture host needs
only a public encryption key. Run `verify` and `restore` on a separate
isolated machine with decryption access. All commands print one JSON
object on success and return a nonzero exit status on failure.

## Prepare the capture host

Use Linux, Python 3.10+, GnuPG 2.2+ and PostgreSQL client tools matching
the server. Run as a dedicated unprivileged account. Keep configurations,
service definitions, executables, mounts and parent directories under
trusted control. Create the working directories in advance. Keep secrets
outside Git and use absolute paths.

1. Copy [backup.example.json](backup.example.json) to
   `/etc/harbor/backup.json`. Set `source` to the direct Harbor API host
   without a scheme and `revision` to the current Helm revision as a
   string. Check the revision and database identity independently.
   The script takes the revision from the configuration.
2. Configure a libpq service with permission to read the entire Harbor
   database, including sequences. Keep passwords in a mode 0600 passfile.
   The tool clears inherited `PG*` variables and supplies the explicit
   database, service and service file. For example, a capture-only
   `/etc/harbor/pg_service.conf` might contain

   ```ini
   [capture]
   host=postgres-east.example.org
   port=5432
   user=harbor_backup
   sslmode=verify-full
   sslrootcert=/etc/harbor/postgres-ca.pem
   passfile=/etc/harbor/harbor.pgpass
   ```

3. Pin a verified OpenPGP encryption certificate exported with
   `gpg --armor --export FINGERPRINT` in the `recipient` file. Protect it
   against replacement. Keep the corresponding private key and an
   independent recovery copy off this machine.
4. Provide a private, encrypted local `scratch` filesystem with room for a
   full plaintext tar and database dump. Use a separate private `output`
   directory with space for the encrypted tar and support for hard links.
   Capture publishes a new mode 0600 file after successful encryption.
   Configure external retention and immutable off-region replication.
5. Isolate all writers including jobs and administrators. Disable
   replication, drain executions, pause garbage collection and retention,
   and [fence Harbor](README.md). Keep external controls in force for the
   entire capture. The shared lock serializes local cuts and captures
   from one installation. It cannot exclude operations elsewhere.
6. Mount the corresponding frozen registry data at `registry` with
   `blobs/sha256/` and `repositories/` directly beneath it. For object
   storage use a complete read-only mount or export of the
   `docker/registry/v2` prefix, including repository links. Refresh the
   snapshot after each drain. Under `configuration`, stage matching
   chart values, version locks, secret and key exports, certificates and
   provider recovery instructions. Use ordinary files in two separate,
   nonempty trees. Symlinks and special files fail the capture. Store
   any required filesystem metadata separately. For an upgrade drill
   also include Core's encryption key and token signing key at
   `configuration/key` and `configuration/private_key.pem`. Prepare
   [the private image and reader](capture.md#prove-private-access-before-an-upgrade)
   before taking the snapshot.

Run the command from `integrations/availability` with a trusted CA bundle
and the same admin credentials as the [availability checks](README.md).
The password file contains only the password.

```bash
export HARBOR_USER=admin
export HARBOR_PASSWORD_FILE=/run/credentials/harbor.password
./backup.py create --config /etc/harbor/backup.json
```

The optional [systemd service](systemd/harbor-backup.service) runs as
`harbor-backup` and loads the admin password from `/etc/harbor/harbor.password`.
Make the PostgreSQL passfile readable only by that account. The
[timer](systemd/harbor-backup.timer) assumes the site will already be
fenced with fresh snapshots staged at 02:00 UTC. Adjust the schedule to
match your maintenance process. Monitor the unit exit status, archive age
and independent restore results.

Before and after making the tar, the script checks Harbor identity,
health, privileges, paused replication and read-only probes. It also
compares filesystem metadata, database row counts and the set of
referenced SHA-256 digests. It refuses empty digest inventories or
missing and corrupt objects referenced by `artifact` and `artifact_blob`.
It also checks that every file under `blobs/sha256/` occupies the exact
path for its computed digest, including objects outside the catalog.
The tar includes a checksum for every file. Files are streamed from the
mount while the inventory and digest sets must fit in memory.

**Keep the returned ciphertext SHA-256 in a separate, authenticated
record.** Anyone with the public key could encrypt a substitute dump.
Never take the expected digest from an unauthenticated archive location.
Only restore trusted dumps. A dump can execute SQL as the restoring role.

## Verify and restore in isolation

Disconnect the drill host and its PostgreSQL server from production
networks. Use the matching PostgreSQL major version, encoding, locale
and extensions. Copy the archive and [restore configuration
example](recovery/restore.example.json) to the drill host. Set the
expected source and revision from the trusted record. Point `keyring`
at a private GnuPG home with the intended key available to its agent.
The tool runs noninteractively and fails if the key requires a prompt.

Use a **separate** PostgreSQL service file on that host, with a local
socket and a non-superuser role allowed to create databases. For example

```ini
[recovery]
host=/run/postgresql
user=harbor_drill
```

Use a new database name and an absent `target` directory under a private
existing parent. Reserve about twice the uncompressed backup size on
encrypted scratch storage plus room for the new database and restored
files. Choose a fresh receipt pathname on a filesystem supporting hard
links. Set `ARCHIVE` and `TRUSTED_SHA256`
from the trusted capture record, adjusting the local archive path as needed.

```bash
args=(--config /etc/harbor/restore.json --archive "$ARCHIVE" --sha256 "$TRUSTED_SHA256")
./backup.py verify "${args[@]}" &&
  ./backup.py restore "${args[@]}" --receipt /var/lib/harbor-drill/restore-7.json
```

- `verify` checks the ciphertext digest before decryption. It checks
  every extracted file against the manifest, validates referenced blobs,
  confirms source and revision and reads the full PostgreSQL dump
  through `pg_restore` without connecting to a database.
- `restore` repeats those checks. It creates a fresh directory and a
  database from `template0`. It loads the dump in one transaction without
  copying ownership, privileges or tablespaces. It compares the restored
  database counts and digest set, then copies and rehashes files under
  `target/registry` and `target/configuration`. It never drops a database
  or overwrites an existing destination.
- Only a successful restore writes the mode 0600
  `coderpunch.harbor/restore-v1` receipt. It records host, Helm revision,
  capture and restore times in Unix seconds and the ciphertext digest.
  This records database and file recovery only. For an upgrade, transfer
  the complete JSON output of `backup.py create` as the trusted
  `<sha256>.json` capture record, keeping the encrypted archive under its
  original name. Run [the private access rehearsal](capture.md#prove-private-access-before-an-upgrade)
  on that archive to produce the required readiness receipt. A receipt
  is local operational evidence and carries no independent signature.

**Restoring an older archive.** Earlier releases could accept damaged,
misplaced or unrelated files under `blobs/sha256/` if no database entry
referenced them. Verification and restore now reject such archives.
Rehearse older backups before relying on them. Keep the originals intact
and recover from a verified earlier checkpoint, or restore a known-good
storage version on an isolated source with matching database state,
repair the underlying storage and take a new fenced backup. Run both
verification and restore against the replacement. Do not edit checksums
or bypass integrity checks.

On failure keep the target isolated. Inspect any partial database,
directory and scratch files. Dispose of them under your recovery policy
and retry with fresh names. Termination or power loss can leave plaintext
in scratch space. No command changes Harbor's fence or redirects traffic.

## Recovery boundary and local test

This is a logical checkpoint. Maintain PostgreSQL point-in-time recovery,
provider bucket versions, Redis persistence, separate package backends
and access policies independently. Restore grants and file metadata,
reapply deployment secrets, map the recovered tree back to the correct
storage prefix and boot a compatible release in isolation. Validate user
access, digest pulls and a disposable push before planning live recovery.
The receipt covers the database and files only.

Run the local drill from an unprivileged Linux account with PostgreSQL
server binaries, client tools and GnuPG installed.

```bash
HARBOR_RECOVERY_DRILL=1 python3 -B test_backup.py -v
```

The drill starts a temporary socket-only PostgreSQL cluster, creates
a disposable encryption key and checks recovery and refusal paths.
It uses fixture data and substitutes the Harbor API gate. No external
database, production credentials or Kubernetes context are used.
