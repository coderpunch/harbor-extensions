# SFTP replication

Run [replicate.py](replicate.py) as an independent, one-way job. It exports
tags from one Harbor repository into a dedicated directory on an SFTP server.
It uses the HTTPS registry API through Skopeo and works independently of the
Core image. The job stays inactive until you run or schedule it.

## Prepare the worker

Use a dedicated unprivileged Linux account with Python 3.11 or newer, Skopeo,
OpenSSH `sftp` and a private temporary directory. Allow space for the largest
multi-platform image, Skopeo's scratch data and one full readback. Each new
archive travels over SFTP twice so the worker can verify what the server stored.

1. Create a Harbor project robot with pull access to the source. Give it
   access to list the tags and read the manifests in that repository.
   Install the registry CA in the worker's trust store if needed.
2. From the worker account run `umask 077` and
   `skopeo login --authfile /var/lib/harbor-export/auth.json harbor.example.org`.
   Use the interactive prompts or a secret manager with `--password-stdin`.
   Supply a dedicated file with an `auths` entry for the exact registry host
   and port. Refresh expiring credentials before the job runs.
3. Provision a separate SFTP-only account, a dedicated noninteractive SSH
   key and an empty remote directory. Restrict the account to that directory,
   with list, read, create, rename and temporary file cleanup rights. Use a
   server with atomic replacement by rename, such as OpenSSH with
   `posix-rename@openssh.com`. Use one writer per destination.
4. Pin the server key in a separate `known_hosts` file after verifying the
   fingerprint with the server administrator. For a custom port, use the
   `[host]:port` form. The worker ignores ssh-agent and SSH config files and
   refuses unknown host keys. Protect the auth file and SSH private key with
   mode 0600 or 0400. Keep the host key file read-only for the worker.

## Preview and run

Adapt the hostnames and paths. Run the example from this directory in Bash.

```bash
job=(
  python3 -I replicate.py sync
  --source harbor.example.org/platform/api
  --include 'v*' --exclude '*-rc*'
  --authfile /var/lib/harbor-export/auth.json
  --host backup.example.org --user harbor-export --port 22
  --directory /archives/platform-api
  --identity /var/lib/harbor-export/id_ed25519
  --known-hosts /etc/harbor-export/known_hosts
)
"${job[@]}" --dry-run
```

The preview queries the registry and reads the destination inventory. It
prints counts, including the number of archives that would be uploaded. Run
`"${job[@]}"` to export. Repeat `--include` or `--exclude` for more case-sensitive
shell patterns. The default includes all tags and exclusions take precedence.
A selection with no tags fails before publication. Use absolute remote paths
whose components start with a letter, digit, hyphen or underscore and contain
only those characters and dots.

Each run resolves each selected tag to a SHA-256 digest and copies by digest.
A moving tag cannot change what an in-progress copy reads. Tag resolution
takes place sequentially so a run can span multiple registry updates.
Skopeo copies all platforms with `--all --preserve-digests`. The worker checks
the archive root against the resolved digest and traverses the manifests,
checking each referenced config and layer's size and digest. An unsupported
format or a digest-changing conversion fails the job.

The worker uploads to a unique temporary name, downloads it, verifies the
bytes, then renames it. The last step replaces `snapshot.json` atomically
after all selected archives are present. Tags sharing a digest use the same
archive. The next run reuses entries from the last snapshot when their files
still exist and repairs missing files. Add `--verify` to download and recheck
existing objects too. A failed check stops publication. Inspect and quarantine
a corrupt object before rerunning. A normal run trusts the existing snapshot
and directory listing. Protect the remote directory against other writers.

The snapshot contains only the current selection. Old archives stay on disk,
including any that finished before a failed publication. Retain older snapshots
separately if you need tag history. Reconcile interrupted runs by rerunning the
job. A lost acknowledgement can occur after an atomic rename. Clean up stale
`.incoming-*` files only when the worker is stopped.

## Read a backup

Download `snapshot.json` using the pinned host key. Look up the desired tag in
`tags` and then its digest in `objects`. Both values use the `sha256:` prefix.
The archive filename is the two hexadecimal strings in that order, separated
by a hyphen and followed by `.tar`. Download it as `backup.tar` to a private
directory. These commands use jq to select one example tag.

```bash
digest=$(jq -er '.tags["v1.2.3"]' snapshot.json)
archive_sha=$(jq -er --arg d "$digest" '.objects[$d]' snapshot.json)
python3 -I replicate.py check backup.tar --digest "$digest" --archive-sha256 "$archive_sha"
skopeo inspect --raw oci-archive:backup.tar:export
```

The checksum detects corruption. For authenticity compare the source digest
with a trusted release record or verify a signature before restoring.
The export includes manifests linked from each selected image index.
It does not separately discover OCI referrers, untagged artifacts or Harbor
project settings. It leaves native Harbor replication policies unchanged.

## Schedule with cron

Install the reviewed script root-owned at `/opt/harbor-export/replicate.py`.
Create `/var/lib/harbor-export` and its `tmp` subdirectory owned by the dedicated
worker, mode 0700. Use the same verified paths and filters from the preview.
Save the following wrapper root-owned and executable at
`/opt/harbor-export/export-api`. It requires GNU timeout and util-linux flock.

```sh
#!/bin/sh
set -eu
umask 077
export PATH=/usr/bin:/bin
export HOME=/var/lib/harbor-export
export TMPDIR="$HOME/tmp"
exec flock -n "$HOME/api.lock" timeout --kill-after=60s 55m \
  python3 -I /opt/harbor-export/replicate.py sync \
    --source harbor.example.org/platform/api --include 'v*' --exclude '*-rc*' \
    --authfile "$HOME/auth.json" --identity "$HOME/id_ed25519" \
    --known-hosts /etc/harbor-export/known_hosts \
    --host backup.example.org --user harbor-export --directory /archives/platform-api \
    --retries 2 --timeout 900
```

After a manual export and verified test restore, an example
`/etc/cron.d/harbor-export` entry runs hourly.

```cron
MAILTO=""
17 * * * * harbor-export /opt/harbor-export/export-api >> /var/lib/harbor-export/export.log 2>&1
```

Monitor the exit status, successful run counts and destination space. Rotate
the log and credentials. Tool output is suppressed to keep credentials out
of logs. Each failed client call retries twice by default with exponential
backoff. Adjust the timeouts to fit the largest expected archive. Remove the
cron entry to stop replication. The source and previous backups stay intact.

## Offline tests

Run `./test.sh` with Bash and Python 3.11+. It uses temporary executables in
place of Skopeo and SFTP and builds a two-platform OCI fixture. Tests cover
tag filters and aliases, moved tags, missing archives, invalid credentials,
retries, corruption, failed publication and secret redaction. Exercise your
real endpoints with a disposable repository and destination before scheduling.
