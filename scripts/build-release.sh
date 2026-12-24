#!/usr/bin/env bash
set -euo pipefail

# Core and Jobservice share one builder stage, including all extension tests.
version=$(scripts/version.sh)
tag="$version-cp.$GITHUB_RUN_NUMBER"
if (( RELEASE_ATTEMPT > 1 )); then tag+=".$RELEASE_ATTEMPT"; fi
case "$1" in
  server) components=(core jobservice) ;;
  portal|events) components=("$1") ;;
  *) exit 2 ;;
esac
for component in "${components[@]}"; do
  case "$component" in
    core|jobservice) options=(--target "$component" .) ;;
    portal) options=(-f portal/Dockerfile .) ;;
    events) options=(integrations/events) ;;
  esac
  image="ghcr.io/$GITHUB_REPOSITORY_OWNER/harbor-$component"
  out="release-out/$component"
  mkdir -p "$out"
  docker buildx build --platform linux/amd64,linux/arm64 \
    --tag "$image:$tag" --label "org.opencontainers.image.revision=$GITHUB_SHA" \
    --label "org.opencontainers.image.source=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY" \
    --label "org.opencontainers.image.version=$tag" \
    --label "io.coderpunch.harbor.upstream=https://github.com/goharbor/harbor/tree/$version" \
    --provenance=mode=max --sbom=true --metadata-file "$out/metadata.json" \
    --output "type=oci,dest=$out/image.tar" "${options[@]}"
  digest=$(jq -er '."containerimage.digest" | select(test("^sha256:[0-9a-f]{64}$"))' "$out/metadata.json")
  scripts/verify-image.sh "$out/image.tar" "$digest" "$component"
  python3 -B scripts/release-evidence.py "$out/image.tar" "$digest" "$out/evidence"
  printf '%s\n' "$digest" > "$out/digest"
  printf '%s\n' "$tag" > "$out/tag"
done
