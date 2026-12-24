#!/usr/bin/env bash
set -euo pipefail
feature_dir=$(cd "$(dirname "$0")" && pwd)
image=$1
tmp=$2
run=(docker run --rm --network none --entrypoint /harbor/harbor_core)
"${run[@]}" --mount "type=bind,src=$feature_dir/example.json,dst=/repositories.json,readonly" \
  -e HARBOR_PACKAGE_REPOSITORIES_CONFIG=/repositories.json "$image" -help >"$tmp/packages.log" 2>&1
grep -q '  -mode string' "$tmp/packages.log"
if "${run[@]}" -e HARBOR_PACKAGE_REPOSITORIES_CONFIG=/missing.json "$image" -help >"$tmp/packages-invalid.log" 2>&1; then
  echo 'Core accepted a missing repository configuration' >&2
  exit 1
fi
grep -q 'invalid package repository config' "$tmp/packages-invalid.log"
