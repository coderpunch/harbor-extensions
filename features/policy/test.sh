#!/usr/bin/env bash
set -euo pipefail
go test "$@" ./pkg/cppolicy
# The policy is loaded at process startup. Use the real manifest handler
# with mocked Harbor data to exercise tag resolution and linked reads.
cfg=$(mktemp)
trap 'rm -f "$cfg"' EXIT
echo '{"projects":[{"project":"prod","deny_at":"High","max_scan_age":"24h"}]}' > "$cfg"
HARBOR_PULL_POLICY_CONFIG="$cfg" CP_POLICY_TEST=1 \
  go test "$@" -count=1 -run '^TestCoderpunchManifestPolicy$' ./server/registry
