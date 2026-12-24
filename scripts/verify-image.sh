#!/usr/bin/env bash
# Check the exact OCI archive handed to the publishing job.
set -euo pipefail

archive=${1:?Expected OCI archive path}
digest=${2:?Expected BuildKit index digest}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
skopeo inspect --raw "oci-archive:$archive" > "$tmp/index.json"
[[ $(skopeo manifest-digest "$tmp/index.json") == "$digest" ]]

# Each platform has one companion manifest containing provenance and an SPDX SBOM.
for arch in amd64 arm64; do
  platform_digest=$(jq -er --arg arch "$arch" '
    [.manifests[] | select(.platform.os == "linux" and .platform.architecture == $arch)]
    | if length == 1 then .[0].digest else error("missing or duplicate platform") end
  ' "$tmp/index.json")
  attestation=$(jq -er --arg subject "$platform_digest" '
    .manifests[] | select(.annotations["vnd.docker.reference.type"] == "attestation-manifest"
                      and .annotations["vnd.docker.reference.digest"] == $subject) | .digest
  ' "$tmp/index.json")
  [[ $attestation =~ ^sha256:[0-9a-f]{64}$ ]]
  tar -xOf "$archive" "blobs/sha256/${attestation#sha256:}" > "$tmp/attestation.json"
  [[ $(skopeo manifest-digest "$tmp/attestation.json") == "$attestation" ]]
  jq -e '
    [.layers[].annotations["in-toto.io/predicate-type"] // empty]
    | any(startswith("https://slsa.dev/provenance/")) and any(. == "https://spdx.dev/Document")
  ' "$tmp/attestation.json" >/dev/null
  echo "linux/$arch $platform_digest with provenance and SBOM $attestation"
done

# Run the native binary without credentials, network access or a database.
image=harbor-core-test:local
skopeo --override-arch amd64 copy "oci-archive:$archive" "docker-daemon:$image"
run=(docker run --rm --network none --entrypoint /harbor/harbor_core)
"${run[@]}" "$image" -help > "$tmp/help.log" 2>&1
grep -q '  -mode string' "$tmp/help.log"
"${run[@]}" --mount "type=bind,src=$PWD/examples/bindings.json,dst=/bindings.json,readonly" \
  -e HARBOR_WORKLOAD_IDENTITY_CONFIG=/bindings.json "$image" -help > "$tmp/config.log" 2>&1
grep -q '  -mode string' "$tmp/config.log"
if "${run[@]}" -e HARBOR_WORKLOAD_IDENTITY_CONFIG=/nonexistent "$image" -help > "$tmp/invalid.log" 2>&1; then
  echo 'Core accepted a missing workload identity configuration' >&2
  exit 1
fi
grep -q 'invalid workload identity configuration' "$tmp/invalid.log"
