#!/usr/bin/env bash
# No registry credentials or container execution are needed to inspect the build.
set -euo pipefail
trivy image --download-db-only
python3 -I -B scripts/scan-images.py candidate
