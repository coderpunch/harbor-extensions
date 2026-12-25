#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$here/prepare-migration.sh" "$tmp" --all
python=python3
if ! python3 -c 'import yaml' 2>/dev/null; then
  python=/usr/bin/python3
fi
export HARBOR_TEST_CHART="$tmp/harbor.tgz" KUBECONFIG=/dev/null
"$python" -B "$here/test_rollout.py"
"$python" -B "$here/test_features.py"
"$python" -B "$here/test_migrate.py"
"$python" -B "$here/test_read_route.py"
