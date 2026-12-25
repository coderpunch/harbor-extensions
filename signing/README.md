# Verify a Harbor extensions release

Start with a trusted copy of [signing/cosign.pub](cosign.pub). Pin this public
key independently of the registry and release assets. The
[image workflow](../.github/workflows/image.yml) signs a release manifest
and each multi-platform image index with the publisher's private key.
This scheme uses neither a public transparency log nor a trusted timestamp.
The zero thresholds below are specific to this private signing configuration.
Check the tag and source revision you intended to deploy, since older signed
releases can also pass signature verification.

## Verify the release and image

Download `release.json` and `release.sigstore.json` from the chosen
[GitHub release](https://github.com/coderpunch/harbor-extensions/releases)
into the current directory. Use Bash, jq, [Cosign 3.1.7](https://github.com/sigstore/cosign/releases/tag/v3.1.7)
and a trusted checkout. Registry verification needs GHCR read access.

```bash
set -euo pipefail
verify=(--key signing/cosign.pub --rekor-threshold=0 --timestamp-threshold=0)
cosign verify-blob "${verify[@]}" --bundle release.sigstore.json release.json
jq '{tag,commit,upstream,images}' release.json
```

New releases also provide a multi-platform OCI archive per component.
Verify the signed inventory first and compare the downloaded file with its
archive checksum. The archive checksum covers the entire tar file, while the
image digest identifies the OCI index inside it.

```bash
component=core
checksum=$(jq -er --arg c "$component" '.images[$c].archiveSHA256 | select(test("^[0-9a-f]{64}$"))' release.json)
echo "$checksum  harbor-$component.oci.tar" | sha256sum -c -
```

After checking those values, verify the Core image. Repeat for `jobservice`,
`portal` and `events` by changing `component`. Keep the index digest in your
deployment manifest.

```bash
component=core
digest=$(jq -er --arg c "$component" '.images[$c].digest | select(test("^sha256:[0-9a-f]{64}$"))' release.json)
ref="ghcr.io/coderpunch/harbor-$component@$digest"
cosign verify "${verify[@]}" "$ref"
cosign verify-attestation "${verify[@]}" --type https://slsa.dev/provenance/v1 "$ref" > verified-provenance.json
cosign verify-attestation "${verify[@]}" --type https://spdx.dev/Document "$ref" > verified-spdx.json
```

These commands verify the signature and subject binding of each statement.
Review the provenance and package inventory before relying on their contents.
Private-key signatures authenticate the publisher. They do not independently
authenticate the workflow identity, certify a SLSA level or guarantee complete
package discovery.

## Index provenance v1

The [build job](../scripts/build-release.sh) invokes Docker Buildx with
[BuildKit attestations](https://docs.docker.com/build/metadata/attestations/).
Each component's OCI index contains Linux amd64 and arm64 images plus
per-platform provenance and SBOMs. The [evidence generator](../scripts/release-evidence.py)
checks the expected index digest, descriptor sizes and SHA-256 hashes, source
labels and the binding of each input statement to its platform manifest.

* The [SLSA v1](https://slsa.dev/provenance/v1) predicate describes assembly
  of the index. External parameters identify the GitHub workflow ref, image
  tag and target platforms. Dependencies include the checked-out revision and
  BuildKit's reported inputs. The builder ID names the workflow at the ref.
  The invocation links to the [Actions run](https://github.com/coderpunch/harbor-extensions/actions/workflows/image.yml)
  attempt. The six byproduct digests locate each platform's manifest,
  provenance statement and SPDX statement in the OCI archive.
* The [SPDX 2.3](https://spdx.github.io/spdx-spec/v2.3/) document preserves
  packages and relationships between retained elements from both platforms.
  Package IDs and local license references include the architecture. A package
  present on both platforms appears twice. File records and file verification
  details remain in the original BuildKit documents. The aggregate marks
  packages with `filesAnalyzed: false`.
* The current Portal also has one shared frontend inventory. The
  [generator](../scripts/portal-inventory.py) verifies both platform
  filesystems, upstream revision, npm lock digests, asset checksums and
  entry points before signing. Records starting with `SPDXRef-frontend-angular-`
  and `SPDXRef-frontend-swagger-` contain the production lock closure and
  Angular license-listed helpers. Each npm checksum covers the source tarball.
  The creation comment includes the hash of the asset manifest. Bundling
  can remove unused dependencies. The records describe build inputs and
  do not establish which functions execute. Custom `cp/` modules have no
  npm dependencies and are covered by the signed image digest.

To reproduce the frontend portion from a current release archive, check
out the exact signed revision, verify the inventory and archive as above,
then run the following from the project root.

```sh
python3 -I -B scripts/portal-inventory.py --archive harbor-portal.oci.tar \
  --digest "$(jq -er .images.portal.digest release.json)" --output frontend.spdx.json
```

The generator writes predicates only. The [publish job](../scripts/publish.sh)
signs the index and attaches both predicates using `cosign attest` against
the **same index digest**. Changing the registry tag does not change the
subject. The original platform statements stay in the index.

The workflow starts on pull requests, code pushes to `main` and explicit
security releases from `main`. Pull requests cannot publish. A security
release builds the reviewed tip of a protected maintenance branch using
main's signing tools. The daily [verification job](../.github/workflows/scan.yml)
checks the signed release and each image, then verifies its attestations
against the tag, digest, source revision, workflow and target platforms.
To inspect an existing build, use the source revision
from the verified manifest and its recorded GitHub run. Re-run the build
job in that workflow to build the same configuration. Run numbers and
attempts affect the tag, so a rebuild can produce a different digest.
An example `externalParameters` object follows. There are no
`internalParameters` in this version.

```json
{
  "workflow": "coderpunch/harbor-extensions/.github/workflows/image.yml@refs/heads/main",
  "image": "ghcr.io/coderpunch/harbor-core:v2.16.0-cp.42",
  "platforms": ["linux/amd64", "linux/arm64"]
}
```

## Require all three statements with Kyverno

For a dedicated Harbor project, copy the image **and its signature and
attestation referrers**, preserving digests. Verify the copied references
before enabling admission control. Render this [optional policy](../deploy/policy/README.md)
for that project with a read-only registry Secret in Kyverno's namespace.

```bash
python3 -B deploy/policy/render.py \
  --scope harbor.example.org/harbor-extensions \
  --public-key signing/cosign.pub \
  --builder 'https://github.com/coderpunch/harbor-extensions/.github/workflows/image.yml@refs/heads/main' \
  --pull-secret kyverno-harbor > harbor-extensions.yaml
```

The scope covers every repository in the named project. Using
`--scope ghcr.io/coderpunch` directly would include unrelated images in
that organization and could block their admission. Review the generated
policy and test it on a disposable project before rollout.
