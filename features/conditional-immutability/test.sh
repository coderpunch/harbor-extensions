#!/usr/bin/env bash
set -euo pipefail

# The controller suite uses fake Harbor managers and transactional row locks.
go test "$@" ./controller/tag
# The upstream push handler TestMain requires Postgres. Test the production
# middleware in isolation with both the original and strict lookup behavior.
dir=server/middleware/immutable
files=("$dir/error.go" "$dir/pushmf.go" "$dir/conditional_test.go")
go test "$@" "${files[@]}"
config=$(mktemp)
trap 'rm -f "$config"' EXIT
echo '{"rules":[{"repository":"prod/**","keep_last":3}]}' > "$config"
HARBOR_CONDITIONAL_IMMUTABILITY_CONFIG=$config go test "$@" "${files[@]}"
HARBOR_CONDITIONAL_IMMUTABILITY_CONFIG=$config go test "$@" -run '^TestConditionalDeleteArtifact$' ./controller/artifact
