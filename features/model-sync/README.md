# Hugging Face model sync in Jobservice

Import a reviewed Hugging Face commit into Harbor as a
[ModelPack](https://github.com/modelpack/model-spec/blob/v0.0.7/docs/spec.md)
artifact. A Harbor administrator can start or schedule the transfer from
**Transfers** after an operator configures a profile. The engine runs inside
Jobservice with its existing Go dependencies. It needs no Python, ORAS or
model runtime. An installation without a profile performs no model imports.

## Configure a profile

Follow the [transfer setup](../transfers/README.md#operator-setup) for
the matching Core, Jobservice and portal images. To make the administrator
controls writable, set `HARBOR_FEATURE_MANAGEMENT=true` on Core.

1. Review the repository, its model card and the redistribution terms.
   Arrange access for gated models with the publisher. Check the proposed
   selection with the optional [CLI preview](../../integrations/model-sync/README.md#preview-a-revision).
   Include any required license and notice files. A matching model card
   identifier alone cannot establish permission to redistribute a model.
2. Create the target project. Set tag immutability for the destination
   repository to prevent concurrent writers replacing a tag. Give a
   dedicated Harbor project robot pull and push access. Use a separate
   repository for each variant of the same model.
3. Mount the same operator-managed JSON profile file read-only in Core and
   Jobservice and set `HARBOR_TRANSFER_CONFIG` to its absolute path on all
   replicas. Use a canonical owner and model name, a full 40-character
   lowercase commit and a registry host with optional port followed by
   the project and repository. Omit any scheme, tag or digest. This sample
   uses a public model and a placeholder Harbor destination.

```json
{
  "profiles": [
    {
      "name": "gpt2-reviewed",
      "kind": "model-sync",
      "config": {
        "model": "openai-community/gpt2",
        "revision": "607a30d783dfa663caf39e06633721c8d4cfcd7e",
        "destination": "harbor.example.org/models/gpt2",
        "allow_licenses": ["mit"],
        "include": ["*.safetensors", "*.json", "README.md", "LICENSE", "merges.txt"],
        "exclude": ["*/*"],
        "max_bytes": 1073741824,
        "robot_file": "/run/harbor/model-robot.json"
      }
    }
  ]
}
```

Mount the following files **only in Jobservice** with read access for the
worker. Core checks profile syntax without opening the files. The worker
loads fresh credentials for each execution.

| Field | File contents |
| --- | --- |
| `robot_file` | JSON with exactly two nonempty string fields, `username` and `password`, for the Harbor robot |
| `hf_token_file` | Optional raw Hub read token restricted to the source repository |
| `registry_ca_file` | Optional PEM trust bundle for the registry in place of system roots |

Use separate credential mounts and restrict edits to the profiles. Registry
requests, token exchanges and uploads require the same HTTPS host and port.
Hub access uses system roots and HTTPS on `huggingface.co`. Downloads can
redirect to its subdomains and subdomains of `hf.co`. The worker strips
authorization on redirects to the CDN. No repository-supplied code runs.

## Start, schedule and verify

In **Transfers**, choose **Run now** for a test project first. Refresh the
job status and inspect the resulting CNAI artifact in Harbor. Its tag is the
full source commit. Check the file list, license and digest before using it.
**Save schedule** with `0 15 3 * * *` checks the same snapshot daily at
03:15 UTC. A scheduled check keeps the reviewed commit pinned. To advance
the commit, stop the schedule, review the new selection, update the profile
on every replica, then run and schedule it again. Previous jobs retain the
old profile fingerprint and cannot run with the replacement settings.

- Globs match the case-sensitive repository path. A star can span
  directories. An exclusion overrides an inclusion. Select at least one
  safetensors, GGUF or ONNX weight. The worker also accepts Markdown,
  README, LICENSE, NOTICE, JSON, text, YAML, Jinja templates, `.model`
  and `.tiktoken` files. It never renders the templates or loads weights.
- Each declared license ID must match an entry in `allow_licenses`.
  Missing or unapproved licenses, unsafe filenames, duplicate selections
  in Hub metadata and unsupported file types stop the transfer.
- Allocate private writable scratch space under `TMPDIR` for the selected
  bytes plus metadata. The default cap is 10 GiB, with an upper bound of
  1 TiB. A run allows 16 MiB of Hub metadata, 16,384 source entries,
  4,096 selected files and four hours.
- The worker verifies the source identity, commit, byte counts, Git blob IDs
  and LFS SHA-256 digests. It stages raw layers, publishes the manifest
  and reads back its digest. The CLI and native worker produce the same
  artifact digest for the same supported selection. A matching tag skips
  the LFS downloads and publication. A conflicting tag fails the job.

## Stop or roll back

Stop the recurring schedule and cancel any outstanding manual job before
removing its profile and revoking credentials. Stopping a job can leave
unreferenced blobs or an already published artifact. Check the commit tag
before repeating a transfer. Consumers can return to the previous digest.
Remove abandoned scratch directories after a hard worker shutdown.

## Local tests

Run `features/model-sync/test.sh` by absolute path from the patched Harbor
`src` directory. Tests use local TLS fixtures for Hub metadata, CDN redirects,
Bearer authentication and OCI storage. They check exact digest compatibility
with the CLI, failures before publication, duplicate runs and final readback.
