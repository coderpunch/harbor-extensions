#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$here/../availability/chart.sh" "$tmp/harbor.tgz"
python=python3
if ! python3 -c 'import yaml' 2>/dev/null; then
  python=/usr/bin/python3
fi
HARBOR_TEST_CHART="$tmp/harbor.tgz" KUBECONFIG=/dev/null "$python" -B "$here/test_rollout.py"
