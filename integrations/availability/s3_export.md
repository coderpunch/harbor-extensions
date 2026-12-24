# Capture a versioned S3 registry

[Coordinated capture](capture.py) can stage live objects from a dedicated,
versioned AWS S3 prefix instead of using a mounted Distribution v2 tree.
The result uses the [same encrypted archive and restore procedure](backup.md).
The exporter reads S3, writes into private local scratch space and removes
its own temporary tree when the command exits normally.

## Configure the capture host

1. Start with a working [capture policy](capture.md). Keep the normal
   Harbor, PostgreSQL, application configuration and encryption checks.
   Set `registry` to a separate **empty** absolute staging directory
   on encrypted storage, mode 0700, owned by the capture account. Allow
   room for every live object in addition to the tar, database dump and
   encrypted archive. Keep the parent directories under trusted control.
   With the [example service](systemd/harbor-capture.service), use a
   dedicated directory such as `/var/lib/harbor-backup/s3`, alongside
   the scratch, state and archive directories. The service restricts
   filesystem writes to `/var/lib/harbor-backup` and hides home directories.
2. Install boto3 into the trusted Python environment that runs
   `capture.py`. The isolated drill used boto3 and botocore 1.45.8.
   Verify that HTTPS to the intended region works from this host and
   that the identity can refresh its credentials over the entire capture.
   Keep credentials out of the policy. Prefer an
   [AWS workload role](https://boto3.amazonaws.com/v1/documentation/api/latest/guide/credentials.html#assume-role-with-web-identity-provider).
   Only use profiles and environment settings controlled by the operator.
   Check service access to role configuration and token files. Run the
   preview under the same account and environment as the capture service.
3. Use a general-purpose S3 bucket with versioning already enabled.
   Choose a bucket name of lowercase letters, digits and hyphens.
   Supply the bucket owner's 12-digit account ID as a string. All reads
   include this expected owner. The client uses the SDK's regional HTTPS
   service endpoint. Custom endpoints are unsupported.
4. Review [S3 IAM actions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html).
   The capture role needs `s3:GetBucketVersioning`, `s3:ListBucket`,
   `s3:ListBucketVersions` and `s3:ListBucketMultipartUploads` on the
   bucket and `s3:GetObjectVersion` on the registry objects. Restrict
   listing to the configured prefix where supported. For SSE-KMS,
   review [GetObject key permissions](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetObject.html)
   for the relevant keys. Grant no bucket writes or deletions to the
   exporter.
5. Add the following top-level `s3` field to the policy. Use the actual
   registry storage root ending in `docker/registry/v2/`, with a trailing
   slash and no leading slash. Choose limits that cover the site’s
   actual usage and expected growth.

```json
{
  "s3": {
    "bucket": "harbor-east-registry",
    "region": "us-east-1",
    "owner": "123456789012",
    "prefix": "harbor/docker/registry/v2/",
    "maxObjects": 100000,
    "maxBytes": 1099511627776,
    "maxVersions": 500000
  }
}
```

`maxObjects` and `maxBytes` bound current objects and their combined
uncompressed size. `maxVersions` bounds all version records including
delete markers. Size the host for the inventories in memory. Each
capture lists the prefix multiple times and downloads every current
object once. Account for storage, transfer and request costs.

## Preview and capture

Use the same preview, approval and execution steps as for
[local capture](capture.md). Changing any S3 setting changes the
approval. Preview and apply both inspect the bucket and read one
version-pinned repository link before the writer closes. A successful
preview does not guarantee that every object is readable.

- Keep external writers, storage lifecycle changes, garbage collection,
  administrative operations and replication into the prefix stopped
  throughout capture. Keep version history and restrict deletion of
  versions separately. S3 listing is paginated. Agreement across reads
  cannot replace writer isolation or detect a change that is completely
  erased between observations.
- The exporter requires enabled bucket versioning, no pending multipart
  uploads and exactly one latest version per key. An unversioned current
  object, unsupported key, pending upload residue, oversized inventory
  or disagreement between the current and version listings stops the
  run. The active tree must consist of SHA-256 blobs, layer links,
  manifest revisions and optional tag links. Directory placeholder
  objects are unsupported.
- Every download requests an exact version and matching ETag. The
  exporter checks lengths, hashes every blob against its path and
  validates each link against an existing blob. It compares version
  history before export, after export and after the encrypted archive
  is staged. A same-content overwrite with a new version fails the
  check. The capture coordinator waits for the final check before
  publishing the archive or reopening writes.
- The archive contains the current files only. Old versions, deleted
  objects, provider metadata, IAM settings and bucket policies stay
  outside it. Maintain provider recovery procedures, object retention
  and an independent immutable copy of the encrypted archive and
  trusted checksum. Restore the tree to a fresh isolated location and
  verify permissions and private pulls before adopting it.

If capture stops, inspect the coordinator's pending record and the
writer fence. A crash may leave plaintext files in staging. Follow
the site's secure disposal procedure and investigate the failure
before restarting. The next run refuses a nonempty staging parent.

## Local verification

The following unit tests require only the standard library.

```bash
python3 -B test_s3_export.py
```

The optional [isolated integration drill](test_s3_export_live.py) requires
the [disposable regression fixture](../regression/README.md) plus boto3
and Moto with the S3 extra installed in its Python environment. Use a
disconnected disposable host with loopback available and a non-root
account. Moto 5.1.20 and boto3 1.45.8 were exercised.

```bash
python3 -I -B test_s3_export_live.py --core "$trial/core" --migrations "$trial/migrations"
```

This drill uploads a temporary local registry's files into an in-process
S3 emulator. It exercises upload refusal, encrypted capture, replacement
of a version with identical bytes, private recovery and access checks.
Distribution itself uses its local driver. Test provider permissions,
KMS access, large objects, retention and the deployed S3 driver in a
separate authorized environment.
