#!/usr/bin/env bash
set -euo pipefail
out=${1:?destination directory}
mkdir -p "$out"
curl -fsSL --retry 3 https://github.com/sigstore/cosign/releases/download/v3.1.7/cosign-linux-amd64 -o "$out/cosign"
printf '%s  %s\n' 51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe "$out/cosign" | sha256sum -c -
chmod +x "$out/cosign"
