#!/usr/bin/env bash
# Verify the signed inventory before scanning its image digests.
set -euo pipefail
cosign verify-blob --key signing/cosign.pub --rekor-threshold=0 --timestamp-threshold=0 \
  --bundle release/release.sigstore.json release/release.json
if [[ -n ${RELEASE_LINE:-} ]]; then
  jq -e --arg tag "${RELEASE_TAG:?}" --arg line "v$RELEASE_LINE." \
    '.tag==$tag and (.upstream|startswith($line)) and (.tag|startswith($line))' release/release.json >/dev/null
fi
trivy image --download-db-only
python3 -I -B scripts/scan-images.py release
