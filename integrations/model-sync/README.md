# Hugging Face model sync

Run this optional CLI outside Harbor. It publishes one selected snapshot of
a Hugging Face repository as a [ModelPack v0.0.7](https://github.com/modelpack/model-spec/blob/v0.0.7/docs/spec.md)
OCI artifact. Harbor 2.16's CNAI processor recognizes the artifact type and
can list the files and display included README and license documents.
Installing the Harbor extensions enables no schedules or imports.

## Preview a revision

Use Python 3.12 or newer. The script uses the standard library only. The
example uses jq to display the [Hub API](https://huggingface.co/docs/hub/api) metadata
and records the exact tag, declared licenses, file paths, sizes and object IDs.
A preview requires no registry access and downloads no model files.

```sh
cd integrations/model-sync
umask 077
review_dir=$(mktemp -d) || exit 1
python3 -I -B model_sync.py openai-community/gpt2 harbor.example.org/models/gpt2 \
  --revision 607a30d783dfa663caf39e06633721c8d4cfcd7e \
  --allow-license mit --include '*.safetensors' --include '*.json' \
  --include README.md --include LICENSE --include merges.txt --exclude '*/*' \
  --max-bytes 1073741824 > "$review_dir/preview.json"
jq '{model,revision,target,bytes,approved_manifest}' "$review_dir/preview.json"
```

- Supply the canonical owner and model name. Use a lowercase registry
  hostname with a dot or an explicit port, then the project and repository.
  Omit the scheme, tag and digest. Choose a full commit with
  `--revision`, or explicitly follow a branch or tag with `--track main`.
  Every download uses the resolved 40-character commit. A pin mismatch
  stops the run.
- Review the model, its terms and redistribution rights before importing.
  Repeat `--allow-license` for each accepted model card identifier. Every
  declared identifier must match exactly. Missing metadata blocks the run.
  The card alone cannot prove that you may redistribute the files. Include
  all required notices and verify that they appear in the preview.
- Quote glob patterns. Both importers use case-sensitive full paths. `*`
  matches zero or more characters and `?` matches one, including `/`.
  Literal characters are ASCII letters, digits, spaces and `_./+@-`.
  Both importers reject bracket expressions and escapes. For example,
  replace `[!a]*.json` with `--include '*.json' --exclude 'a*.json'`.
  Use up to 64 patterns, each up to 512 characters. Repeated includes
  form a union. Exclusions win.
  At least one `.safetensors`, `.gguf` or `.onnx` file is required.
  The other supported types are README, LICENSE, NOTICE, Markdown, JSON,
  plain text, YAML, Jinja templates, `.model` and `.tiktoken`. Unsupported
  selections, unsafe paths and duplicates fail. The importer never imports
  Python modules from the model, loads weights or evaluates templates.
- Adjust `--max-bytes` for the available scratch space. The default is 10 GiB
  and the selection limit is 4,096 files. Use a private temporary filesystem
  large enough to hold the selection and a little metadata.
- For private or gated repositories, arrange access with the publisher and
  supply `--hf-token-file /run/harbor-model-sync/hf-token` pointing to a
  read-only, narrowly scoped credential. Hub credentials stay on
  `huggingface.co`. The client follows HTTPS redirects to Hugging Face CDN
  hosts without forwarding the token.

### Review the selection

Compare the destination, source revision, file list, declared licenses and
object IDs in `preview.json` against your intended import. Save the reviewed
`approved_manifest.digest` separately. Treat private model paths as private
metadata. Do not automatically approve fresh output from a tracking job.

The digest covers the model, exact commit, destination repository, licenses
and selected files sorted by path. Each entry includes the path, byte count
and upstream object identity (`git:` for Git blobs and `sha256:` for LFS).
The digest identifies this input selection. Consumers use the separate OCI
digest reported after publication. For the native Jobservice path, follow
the [profile setup](../../features/model-sync/README.md#configure-a-profile)
with this same preview. The standalone publication steps below are optional.

## Publish

1. Create the destination project and grant a dedicated identity pull and
   push access only to that project. Have your credential manager mount a
   short-lived Docker registry config at `/run/harbor-model-sync/config.json`.
   Restrict file access to the job. Keep the source credentials separate.
   Avoid command-line tokens and persistent registry logins.
2. Set a Harbor tag immutability rule for the target repository before
   unattended runs. Use a separate repository for each variant. A prior
   lookup cannot prevent a second writer racing the final tag operation.
3. Install [ORAS 1.5.0](https://github.com/oras-project/oras/releases/tag/v1.5.0).
   The supplied installer checks the pinned archive SHA-256 on Linux
   amd64 or arm64. It requires Bash, curl, tar, sha256sum and install.

   ```sh
   mkdir -p "$HOME/.local/bin"
   ./install-oras.sh "$HOME/.local/bin"
   export PATH="$HOME/.local/bin:$PATH"
   ORAS_TEST_BIN="$HOME/.local/bin/oras" ./test.sh
   ```

4. Use the same destination, source and filters as the reviewed preview.
   Remove the output redirection. Add `--registry-config /run/harbor-model-sync/config.json`
   and `--approve-manifest "$REVIEWED_DIGEST" --apply`. Set `REVIEWED_DIGEST`
   to the full reviewed `sha256:` value. A missing approval or a changed
   selection stops publication before downloading model files or contacting
   the registry. Use a registry hostname with an optional port and no scheme,
   tag or digest. The registry must support HTTPS.

The CLI checks each Git blob ID or Git LFS SHA-256 and byte count before
[ORAS copies the OCI layout](https://oras.land/docs/commands/oras_cp/).
It tags the artifact with the full commit and verifies the registry digest
after the copy. Save the printed digest for consumers. No mutable alias is
created. Repeating a successful run reads the ordinary Git files to compute
the manifest, then skips unchanged LFS downloads and the copy. A different
manifest at the same tag stops the run. A failed network operation can leave
unreferenced blobs, or a completed tag if only the final check failed.
Rerun with the same commit to reconcile.

## Schedule and stop

[model-sync.cron](model-sync.cron) is an inactive example for a UTC Linux
host with cron, flock and timeout. Use a dedicated unprivileged `model-sync`
account. Install the script and verified ORAS binary under
`/opt/harbor-model-sync/` and `/opt/harbor-model-sync/bin/` respectively,
writable only by administrators. Give the account a private directory
`/var/lib/harbor-model-sync` with mode 0700. Mount credentials for that
account under `/run/harbor-model-sync` and direct cron output to a restricted
log. Monitor nonzero exit codes and clean up stale scratch directories if a
job is killed.

Edit the sample, run the preview as the service account and verify one
manual import in an isolated project. For a daily check at 03:15 UTC,
install the edited file as `/etc/cron.d/harbor-model-sync` with root
ownership and mode 0644 and uncomment the schedule. Replace the digest
placeholder first. The example follows `main` and stops whenever the commit
changes. Review a fresh preview before updating the digest. Use `--revision`
for a reviewed pin. Disable the cron entry and
revoke access to stop. Point consumers back to the preceding digest to
roll back. No automatic deletion or promotion runs.

## Offline checks

Run `./test.sh` with Python and Bash. Fixtures replace the Hub and registry.
Set `ORAS_TEST_BIN` to the verified binary to also copy a synthetic model
between two local OCI layouts. Neither test mode contacts a real registry
or downloads a model.
