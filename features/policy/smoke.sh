#!/usr/bin/env bash
set -euo pipefail
feature_dir=$(cd "$(dirname "$0")" && pwd)
image=$1
tmp=$2
run=(docker run --rm --network none --entrypoint /harbor/harbor_core)
"${run[@]}" --mount "type=bind,src=$feature_dir/example.json,dst=/policy.json,readonly" \
  -e HARBOR_PULL_POLICY_CONFIG=/policy.json "$image" -help >"$tmp/policy.log" 2>&1
grep -q '  -mode string' "$tmp/policy.log"
if "${run[@]}" -e HARBOR_PULL_POLICY_CONFIG=/no-such-file "$image" -help >"$tmp/policy-error.log" 2>&1; then
  echo 'Core accepted a missing project policy' >&2
  exit 1
fi
grep -q 'cannot open HARBOR_PULL_POLICY_CONFIG' "$tmp/policy-error.log"
