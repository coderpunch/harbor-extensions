#!/usr/bin/env bash
set -euo pipefail

dir=$(cd "$(dirname "$0")" && pwd)
image=$1
tmp=$2
run=(docker run --rm --network none --entrypoint /harbor/harbor_core)
"${run[@]}" --mount "type=bind,src=$dir/examples/links.json,dst=/links.json,readonly" \
  -e HARBOR_LINKED_PROJECTS_CONFIG=/links.json "$image" -help > "$tmp/links.log" 2>&1
grep -q '  -mode string' "$tmp/links.log"
if "${run[@]}" -e HARBOR_LINKED_PROJECTS_CONFIG=/missing "$image" -help > "$tmp/links-invalid.log" 2>&1; then
  echo 'Core accepted a missing linked projects configuration' >&2
  exit 1
fi
grep -q 'cannot open linked projects configuration' "$tmp/links-invalid.log"
