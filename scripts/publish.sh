#!/usr/bin/env bash
# Runs only in the trusted publication job. Do not run any built container here.
set -euo pipefail
umask 077
version=$(scripts/version.sh)
components=(core jobservice portal events)
tag=$(<release-out/core/tag)
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+-cp\.[0-9]+(\.[0-9]+)?$ ]]
# Emergency fixes target an older version, but signing always uses main's tools.
if [[ -n ${MAINTENANCE_LINE:-} ]]; then
  version=${tag%-cp.*}
  [[ $GITHUB_REF == refs/heads/main && $GITHUB_EVENT_NAME == workflow_dispatch ]]
  [[ ${version%.*} == "v$MAINTENANCE_LINE" ]]
fi
[[ "$tag" == "$version-cp.$GITHUB_RUN_NUMBER" || "$tag" == "$version-cp.$GITHUB_RUN_NUMBER."* ]]
key=$(mktemp)
trap 'rm -- "$key"' EXIT
printf '%s\n' "${HARBOR_COSIGN_KEY:?missing signing key}" > "$key"
unset HARBOR_COSIGN_KEY
cosign public-key --key "$key" | cmp signing/cosign.pub -
sign=(--yes --key "$key" --signing-config signing/private.json)
verify=(--key signing/cosign.pub --rekor-threshold=0 --timestamp-threshold=0)

mkdir -p release
: > release-out/images
# Check every archive and refuse existing, different tags before writing anything.
for component in "${components[@]}"; do
  dir="release-out/$component"
  [[ $(<"$dir/tag") == "$tag" ]]
  digest=$(<"$dir/digest")
  [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]
  image="ghcr.io/$GITHUB_REPOSITORY_OWNER/harbor-$component"
  skopeo inspect --raw "oci-archive:$dir/image.tar" > "$dir/index.json"
  [[ $(skopeo manifest-digest "$dir/index.json") == "$digest" ]]
  python3 -B scripts/release-evidence.py "$dir/image.tar" "$digest" "$dir/evidence"
  jq -e --arg ref "$image:$tag" '.buildDefinition.externalParameters.image == $ref' \
    "$dir/evidence/provenance.json" >/dev/null
  if skopeo inspect --raw --retry-times 3 "docker://$image:$tag" > "$dir/remote.json" 2> "$dir/inspect.err"; then
    cmp "$dir/index.json" "$dir/remote.json"
  elif ! grep -Eiq 'manifest unknown|name unknown|manifest_unknown|name_unknown' "$dir/inspect.err"; then
    cat "$dir/inspect.err" >&2
    exit 1
  fi
  cp "$dir/image.tar" "release/harbor-$component.oci.tar"
  archive=$(sha256sum "release/harbor-$component.oci.tar" | cut -d' ' -f1)
  jq -cn --arg name "$component" --arg image "$image" --arg digest "$digest" --arg archive "$archive" \
    '{key:$name,value:{image:$image,digest:$digest,archiveSHA256:$archive}}' >> release-out/images
done
for component in "${components[@]}"; do
  dir="release-out/$component"
  digest=$(<"$dir/digest")
  image="ghcr.io/$GITHUB_REPOSITORY_OWNER/harbor-$component"
  ref="$image@$digest"
  if [[ ! -s $dir/remote.json ]]; then
    skopeo copy --all --preserve-digests --retry-times 3 "oci-archive:$dir/image.tar" "docker://$image:$tag"
  fi
  skopeo inspect --raw --retry-times 3 "docker://$image:$tag" > "$dir/remote.json"
  cmp "$dir/index.json" "$dir/remote.json"
  cosign sign "${sign[@]}" "$ref"
  cosign verify "${verify[@]}" "$ref" >/dev/null
  for predicate in provenance spdx; do
    case $predicate in
      provenance) type=https://slsa.dev/provenance/v1 ;;
      spdx) type=https://spdx.dev/Document ;;
    esac
    cosign attest "${sign[@]}" --type "$type" --predicate "$dir/evidence/$predicate.json" "$ref"
    cosign verify-attestation "${verify[@]}" --type "$type" "$ref" > /dev/null
  done
  echo "Verified $image:$tag@$digest"
done
jq -s --arg tag "$tag" --arg source "$GITHUB_SHA" --arg upstream "$version" \
  '{tag:$tag,upstream:$upstream,commit:$source,images:from_entries}' release-out/images >release/release.json
cosign sign-blob "${sign[@]}" --bundle release/release.sigstore.json release/release.json
cosign verify-blob "${verify[@]}" --bundle release/release.sigstore.json release/release.json
{
  echo "Built from Harbor $version at Coderpunch revision \`$GITHUB_SHA\`."
  echo
  echo 'Each signed multi-platform image has signed SLSA provenance and an SPDX SBOM.'
  echo
  if [[ -z ${MAINTENANCE_LINE:-} ]]; then
    echo "**Before upgrading from cp.14 or earlier**, drain old Events queues and migrate model profiles."
    echo "See the [upgrade steps]($GITHUB_SERVER_URL/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/README.md#choose-a-rollout-order) for applicable features and restore checks."
    echo
  fi
  jq -r '.tag as $tag | .images[] | "* `\(.image):\($tag)@\(.digest)`"' release/release.json
  echo
  echo "[Verification instructions]($GITHUB_SERVER_URL/$GITHUB_REPOSITORY/blob/$GITHUB_SHA/signing/README.md)"
} | tee release/notes.md >>"$GITHUB_STEP_SUMMARY"
echo "tag=$tag" >>"$GITHUB_OUTPUT"
