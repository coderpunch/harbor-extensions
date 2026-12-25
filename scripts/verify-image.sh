#!/usr/bin/env bash
# Check the exact OCI archive handed to the publishing job.
set -euo pipefail

archive=${1:?Expected OCI archive path}
digest=${2:?Expected BuildKit index digest}
component=${3:-core}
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
image="harbor-$component-test:local"
skopeo --override-arch amd64 copy "oci-archive:$archive" "docker-daemon:$image"
case $component in
  portal)
    docker run --rm --network none --entrypoint /bin/sh "$image" -ec '
      nginx -t
      cd /usr/share/nginx/html
      sha256sum -c /usr/share/harbor-build/SHA256SUMS >/dev/null
      test -s cp/transfers.js
      test -s swagger-ui.bundle.js
      grep -q /cp/panel.js index.html
      for module in panel organizations reports settings packages identity; do
        test -s "cp/$module.js"
        test -s "cp/$module.css"
      done
      test -s cp/features.json
      test -s cp/administration.js
    '
    exit 0
    ;;
  events) docker run --rm --network none "$image" --help; exit 0 ;;
  jobservice)
    instance=$(docker create --network none "$image")
    docker cp "$instance:/harbor/harbor_jobservice" "$tmp/jobservice"
    docker container rm -v "$instance" >/dev/null
    python3 scripts/check-jobservice.py "$tmp/jobservice"
    exit 0
    ;;
  core)
    docker run --rm --network none --entrypoint /harbor/harbor_core "$image" -help > "$tmp/direct.log" 2>&1
    grep -q '  -mode string' "$tmp/direct.log"
    ;;
  *) echo "Unknown component $component" >&2; exit 1 ;;
esac
run=(docker run --rm --network none)
"${run[@]}" "$image" -help > "$tmp/help.log" 2>&1
grep -q '  -mode string' "$tmp/help.log"
for suite in features/*/smoke.sh; do
  [[ -f $suite ]] || continue
  bash "$suite" "$image" "$tmp"
done
