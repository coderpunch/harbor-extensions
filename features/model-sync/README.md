# Hugging Face model sync in Jobservice

Import a reviewed Hugging Face commit into Harbor as a
[ModelPack](https://github.com/modelpack/model-spec/blob/v0.0.7/docs/spec.md)
artifact. A Harbor administrator can start or schedule the transfer from
**Transfers** after an operator configures a profile. The engine runs inside
Jobservice with its existing Go dependencies. Python is only needed on
the operator's machine for the CLI preview. The worker needs no Python,
ORAS or model runtime. An installation without a profile performs no
model imports.

## Configure a profile

Follow the [transfer setup](../transfers/README.md#operator-setup) for
the matching Core, Jobservice and portal images. To make the administrator
controls writable, set `HARBOR_FEATURE_MANAGEMENT=true` on Core.

1. Review the repository, its model card and the redistribution terms.
   Arrange access for gated models with the publisher. Check the proposed
   selection with the [CLI preview](../../integrations/model-sync/README.md#preview-a-revision).
   Include any required license and notice files. A matching model card
   identifier alone cannot establish permission to redistribute a model.
2. Create the target project. Set tag immutability for the destination
   repository to prevent concurrent writers replacing a tag. Give a
   dedicated Harbor project robot pull and push access. Use a separate
   repository for each variant of the same model.
3. Use the intended destination and the final filters in the preview.
   Review each selected file, its size and Git or LFS object ID, the model,
   the resolved commit, destination and declared licenses. Copy the
   reviewed `approved_manifest.digest` into `REVIEWED_DIGEST`. This digest
   identifies the selected inputs. The published artifact has a separate
   OCI digest.
4. In the same shell as the preview, use jq to generate a candidate
   profile from the reviewed file. A mismatched digest fails the command.
   The sample uses a public model and a placeholder destination. Adjust
   credential paths as needed before installing the new profile.

```sh
jq -ce --arg reviewed "$REVIEWED_DIGEST" '
  select(.approved_manifest.digest == $reviewed) |
  {profiles: [{
    name: "gpt2-reviewed", kind: "model-sync",
    config: ({model, revision, destination, allow_licenses, include, exclude,
              max_bytes, approved_manifest} +
             {robot_file: "/run/harbor/model-robot.json"})
  }]}
' "$review_dir/preview.json" > "$review_dir/transfers.new.json"
```

5. After a successful conversion, merge the candidate profile into any
   existing transfer bundle. The entire JSON file must fit in 1 MiB.
   Mount the same bundle read-only on every Core and Jobservice replica
   and set `HARBOR_TRANSFER_CONFIG` to its absolute path. Restrict access
   to both the bundle and preview for private models.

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

## Upgrade existing profiles

Profiles without `approved_manifest` invalidate the entire transfer bundle.
Older versions reject the new field. Before upgrading, stop model schedules
and drain their jobs. Keep the old bundle for rollback. Temporarily remove
the model profiles on every replica, retaining any SFTP profiles or using
`{"profiles":[]}` if none remain. Upgrade Core, Jobservice and the portal
together. Review each model again, install the new profiles, then recreate
the schedules. Standalone CLI publishers also need `--approve-manifest`.

## Start, schedule and verify

In **Transfers**, compare the displayed files, sizes, object IDs, licenses
and approval digest with the reviewed preview. Choose **Run now** for a
test project first. Refresh the job status and inspect the resulting CNAI
artifact in Harbor. Its tag is the full source commit. Check the file list,
license and digest before using it.
**Save schedule** with `0 15 3 * * *` checks the same snapshot daily at
03:15 UTC. A scheduled check keeps the reviewed commit pinned. To advance
the commit, stop the schedule, review the new selection, update the profile
on every replica, then run and schedule it again. Previous jobs retain the
old profile fingerprint and cannot run with the replacement settings.

- Globs match the case-sensitive repository path. A star can span
  directories and a question mark matches one character including a slash.
  Use ASCII letters, digits, spaces and `_./+@-` as literals. Bracket
  expressions and escapes are unsupported. Use at most 64 patterns total,
  up to 512 characters each. An exclusion overrides an inclusion. Select at
  least one safetensors, GGUF or ONNX weight. The worker also accepts Markdown,
  README, LICENSE, NOTICE, JSON, text, YAML, Jinja templates, `.model`
  and `.tiktoken` files. It never renders the templates or loads weights.
- Each declared license ID must match an entry in `allow_licenses`.
  Missing or unapproved licenses, unsafe filenames, duplicate selections
  in Hub metadata and unsupported file types stop the transfer.
- Allocate private writable scratch space under `TMPDIR` for the selected
  bytes plus metadata. The default cap is 10 GiB, with an upper bound of
  1 TiB. A run allows 16 MiB of Hub metadata, 16,384 source entries,
  4,096 selected files and four hours.
- The worker compares live Hub metadata with the reviewed selection on
  every run, including retries. Any changed selected file, object ID, size
  or license stops the job before file downloads or registry access.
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
