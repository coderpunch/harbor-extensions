#!/usr/bin/env bash
# Verify the private signed inventory before scanning its image digests.
set -euo pipefail
cosign verify-blob --key signing/cosign.pub --rekor-threshold=0 --timestamp-threshold=0 \
  --bundle release/release.sigstore.json release/release.json
trivy image --download-db-only
python3 -I -B scripts/scan-images.py release
