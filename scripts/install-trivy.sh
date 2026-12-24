#!/usr/bin/env bash
set -euo pipefail
out=${1:?destination directory}
mkdir -p "$out"
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
curl -fsSL --retry 3 https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz -o "$archive"
printf '%s  %s\n' c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 "$archive" | sha256sum -c -
tar -xzf "$archive" -C "$out" trivy
