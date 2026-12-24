#!/usr/bin/env bash
# Verify the release inventory before using its immutable private image references.
set -euo pipefail
mkdir -p scans
cosign verify-blob --key signing/cosign.pub --rekor-threshold=0 --timestamp-threshold=0 \
  --bundle release/release.sigstore.json release/release.json
trivy image --download-db-only
echo '| Component | Platform | Critical | High |' >>"$GITHUB_STEP_SUMMARY"
echo '| --- | --- | ---: | ---: |' >>"$GITHUB_STEP_SUMMARY"
failed=0
for component in core jobservice portal events; do
  image=$(jq -er --arg key "$component" '.images[$key].image' release/release.json)
  digest=$(jq -er --arg key "$component" '.images[$key].digest' release/release.json)
  [[ $image == "ghcr.io/$GITHUB_REPOSITORY_OWNER/harbor-$component" && $digest =~ ^sha256:[0-9a-f]{64}$ ]]
  cosign verify --key signing/cosign.pub --rekor-threshold=0 --timestamp-threshold=0 "$image@$digest" >/dev/null
  for arch in amd64 arm64; do
    report="scans/$component-$arch.json"
    if ! trivy image --skip-db-update --timeout 5m --image-src remote --platform "linux/$arch" \
        --scanners vuln --format json --output "$report" "$image@$digest"; then
      echo "::error::Scan failed for $component on linux/$arch"
      failed=1
      continue
    fi
    critical=$(jq '[.Results[]?.Vulnerabilities[]? | select(.Severity=="CRITICAL")] | length' "$report")
    high=$(jq '[.Results[]?.Vulnerabilities[]? | select(.Severity=="HIGH")] | length' "$report")
    echo "| $component | linux/$arch | $critical | $high |" >>"$GITHUB_STEP_SUMMARY"
    if (( critical > 0 )); then
      echo "::warning::$critical critical findings in $component on linux/$arch. Review the scan artifact."
    fi
  done
done
exit "$failed"
