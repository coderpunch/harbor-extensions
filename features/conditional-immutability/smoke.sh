#!/usr/bin/env bash
set -euo pipefail
feature_dir=$(cd "$(dirname "$0")" && pwd)
image=$1
tmp=$2
run=(docker run --rm --network none --entrypoint /harbor/harbor_core)
"${run[@]}" --mount "type=bind,src=$feature_dir/examples/rules.json,dst=/rules.json,readonly" \
  -e HARBOR_CONDITIONAL_IMMUTABILITY_CONFIG=/rules.json "$image" -help > "$tmp/conditional-valid.log" 2>&1
grep -q '  -mode string' "$tmp/conditional-valid.log"
if "${run[@]}" -e HARBOR_CONDITIONAL_IMMUTABILITY_CONFIG=/dev/null "$image" -help > "$tmp/conditional-invalid.log" 2>&1; then
  echo 'Core accepted an empty conditional immutability policy' >&2
  exit 1
fi
grep -q 'invalid conditional immutability configuration' "$tmp/conditional-invalid.log"
