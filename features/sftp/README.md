# SFTP archive and restore

The [transfer job](../transfers/) can move a tagged Harbor image or multi-platform
index to SFTP and restore it to a Harbor repository. The Go implementation
runs inside Jobservice. It needs no external executable or Docker socket.
Use one profile per direction and tag. Without a configured profile, no
transfer runs.

## Configure the profiles

Set `HARBOR_TRANSFER_CONFIG` on Core and Jobservice to matching, read-only
administrator-provided JSON files. See the [example profiles](../../overlay/pkg/cptransfer/testdata/profiles.json).
This export profile shows the SFTP fields. Replace the example values,
including the host key fingerprint.

```json
{
  "profiles": [
    {
      "name": "archive-release",
      "kind": "sftp",
      "config": {
        "direction": "export",
        "repository": "harbor.example.org/platform/api",
        "tag": "release",
        "robot_file": "/run/secrets/archive.json",
        "registry_ca_file": "/run/secrets/registry-ca.pem",
        "sftp_address": "backup.example.org:22",
        "sftp_user": "archive",
        "sftp_key_file": "/run/secrets/archive-key",
        "sftp_host_key": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "directory": "/archives/api",
        "max_bytes": 21474836480
      }
    }
  ]
}
```

Only Jobservice reads the credentials. Mount these files read-only for its
runtime user and keep them out of the profile, image and repository.

* `robot_file` contains one JSON object with string fields `username` and
  `password`. Create a dedicated pull-only robot for exports. Use a separate
  robot with pull and push on the recovery project for imports. Keep the
  profile under administrator control because it pairs each credential with
  an endpoint.
* `registry_ca_file` is an optional PEM trust bundle for a private registry.
  Omit it to use system trust. All registry requests use TLS, including
  token requests and blob transfers. The registry, token realm and blob
  URLs must share a host and port. Disable redirects to external storage on
  the source if necessary.
* `sftp_key_file` is a private key usable without an interactive passphrase.
  Restrict the corresponding SFTP account to the archive directory. Verify
  the server's public host key with its operator and use its OpenSSH SHA-256
  fingerprint in `sftp_host_key`. A key rotation requires updating that pin.
* Provision a dedicated canonical absolute directory with no symlinks. The
  export account needs create, chmod, read, cleanup and rename permissions.
  The import account only needs read access. Use a single writer.
* `max_bytes` limits an archive to 20 GiB by default, with an upper bound
  of 1 TiB. Give Jobservice writable temporary storage for one unpacked
  archive during verification and restore. Set `TMPDIR` to the volume if
  necessary. Transfers have a one-hour deadline.

## Export and test recovery

1. Record the trusted SHA-256 digest from Harbor. For a fixed release, set
   `digest` to that value, including `sha256:`, to reject a moved tag. Omit
   the field for a recurring export that follows a tag. Start the profile
   from the transfer controls and check its final status.
2. Find `<64 lowercase hexadecimal digits>.oci.tar` under `directory`. The
   filename uses the top-level manifest digest without the `sha256:` prefix.
   The exporter streams dependencies by digest, checks the descriptor sizes
   and hashes, reads the staged upload back and checks its checksum before
   renaming it. A repeat export fully verifies an existing archive and
   leaves it intact. Quarantine a corrupt object before rerunning.
3. Add a second named profile with `direction` set to `import`, the **required**
   trusted `digest`, the same directory, read-only SFTP credentials and
   the recovery robot. Set `repository` and `tag` to a dedicated recovery
   target. An import can replace a mutable tag. Harbor's authorization and
   immutability rules still apply.
4. Run that profile. Jobservice validates the complete archive in a private
   temporary directory before any push. It uploads dependencies before the
   target tag and reads back the registry digest. Verify each target platform
   can be pulled. Only enable a recurring export after this recovery trial.

Cancel active transfers and remove schedules before retiring a profile.
Cancellation closes the SSH connection and stops registry requests. A lost
connection during the final rename or tag update can leave a completed
write. Verify the target before retrying. Clean up abandoned `.incoming-*`
files only while no transfer is running. Existing archives and images stay
in place.

## Coverage and limits

The archive holds one uncompressed OCI layout with a single root descriptor.
Both OCI and Docker schema 2 images and indexes are supported, including
attestations referenced by an index. Descriptors must be SHA-256 and contain
no external URLs. Inline data is checked against the descriptor digest. The graph is limited to 10,000 entries and
16 MiB per manifest or config. Detached referrers, separate tag histories,
Harbor project data and permission settings are outside this transfer.
A digest verifies content. Check release authenticity independently before
choosing the import digest.

The [feature tests](test.sh) run against temporary authenticated TLS registry
and SSH/SFTP servers on loopback. They exercise both transfer directions,
shared archive reuse, multi-platform pulls, wrong host keys, credential
redaction, cancellation, archive corruption, unsafe paths and size limits.
