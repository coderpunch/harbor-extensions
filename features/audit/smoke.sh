#!/usr/bin/env bash
set -euo pipefail
feature_dir=$(cd "$(dirname "$0")" && pwd)
image=$1
tmp=$2
run=(docker run --rm --network none --entrypoint /harbor/harbor_core)
"${run[@]}" --mount "type=bind,src=$feature_dir/example.json,dst=/audit.json,readonly" \
  -e HARBOR_AUDIT_EXPORT_CONFIG=/audit.json "$image" -help > "$tmp/audit.log" 2>&1
grep -q '  -mode string' "$tmp/audit.log"
if "${run[@]}" -e HARBOR_AUDIT_EXPORT_CONFIG=/nonexistent "$image" -help > "$tmp/audit-invalid.log" 2>&1; then
  echo 'Core accepted a missing audit export configuration' >&2
  exit 1
fi
grep -q 'invalid Harbor audit export configuration' "$tmp/audit-invalid.log"
