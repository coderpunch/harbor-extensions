#!/usr/bin/env bash
# Obtain only the signed release inputs used by the scheduled local drills.
set -euo pipefail
repo=${GITHUB_REPOSITORY:?}
owner=${GITHUB_REPOSITORY_OWNER:?}
tag=$(python3 -I -B maintenance/lines.py scans | jq -er '.[0].tag | select(length>0)')
dir=release-out/core
mkdir -p "$dir"
gh release download "$tag" -R "$repo" --pattern 'release*.json' --dir "$dir"
cosign verify-blob --key signing/cosign.pub --rekor-threshold=0 --timestamp-threshold=0 \
  --bundle "$dir/release.sigstore.json" "$dir/release.json"
ref="ghcr.io/$owner/harbor-core"
jq -e --arg tag "$tag" --arg image "$ref" '
  .tag==$tag and (.commit | test("^[0-9a-f]{40}$")) and
  .images.core.image==$image and (.images.core.digest | test("^sha256:[0-9a-f]{64}$")) and
  (.images.core.archiveSHA256 | test("^[0-9a-f]{64}$"))
' "$dir/release.json" >/dev/null
jq -r .images.core.digest "$dir/release.json" >"$dir/digest"
gh release download "$tag" -R "$repo" --pattern harbor-core.oci.tar --output "$dir/image.tar"
echo "$(jq -r .images.core.archiveSHA256 "$dir/release.json")  $dir/image.tar" | sha256sum -c -
echo "Rehearsing $tag at $(<"$dir/digest")"
