# Scheduled ModelPack trial

Run the [model scenario](model.py) after [preparing the isolated release
environment](../README.md#run-the-same-scenarios).

```bash
scripts/run-regression.sh "$trial" model
```

The test requires a fresh loopback-only network namespace. It refuses to
start the worker on a machine with any additional network interface.
Use the packaged Core and Jobservice and disposable credentials only.
The [synthetic Hub](model_fixture.py) uses a temporary certificate inside
the test. Its HTTPS proxy serves the model fixture and passes registry
TLS through to the local Harbor service. It has no general forwarding
route. No Hugging Face account, cluster, external registry or ORAS binary
is required.

1. The [Python CLI](../../model-sync/README.md) previews metadata for a
   fixed synthetic commit. The selection uses nested directories, a file
   with a space, Git blobs, an LFS object and excluded files. The trial
   computes a reference OCI manifest with the CLI's local layout builder.
2. Core reads the CLI approval and returns the same preview through its
   administration API. An administrator schedules the profile every
   minute. The trial follows the real periodic Jobservice execution and
   stops the schedule after success. The first execution can take a minute.
3. A project robot publishes the model to a private repository. The trial
   checks every download, the manifest digest and all blob bytes. It
   verifies that an anonymous request cannot read the manifest.
4. The Hub advertises an extra matching file at the same commit. A manual
   rerun must fail after reading metadata, before any file download or new
   registry connection. The original digest and blobs must still match.

This checks transfer mechanics with synthetic bytes. It does not exercise
live Hub availability, production credentials, CDN behavior or model inference.
