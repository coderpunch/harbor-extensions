#!/usr/bin/env bash
set -euo pipefail
feature_dir=$(cd "$(dirname "$0")" && pwd)
image=$1
tmp=$2
run=(docker run --rm --network none --entrypoint /harbor/harbor_core)
"${run[@]}" --mount "type=bind,src=$feature_dir/examples/bindings.json,dst=/bindings.json,readonly" \
  -e HARBOR_WORKLOAD_IDENTITY_CONFIG=/bindings.json "$image" -help > "$tmp/config.log" 2>&1
grep -q '  -mode string' "$tmp/config.log"
if "${run[@]}" -e HARBOR_WORKLOAD_IDENTITY_CONFIG=/nonexistent "$image" -help > "$tmp/invalid.log" 2>&1; then
  echo 'Core accepted a missing workload identity configuration' >&2
  exit 1
fi
grep -q 'invalid workload identity configuration' "$tmp/invalid.log"
