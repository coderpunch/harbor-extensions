#!/usr/bin/env bash
# No kubeconfig or Harbor credentials needed. Optional drills stay on loopback.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$here/chart.sh" "$tmp/harbor.tgz"
"$here/chart.sh" "$tmp/maintenance.tgz" v2.15.5
python=python3
if ! python3 -c 'import yaml' 2>/dev/null; then
  # Ubuntu includes python3-yaml with its system interpreter.
  python=/usr/bin/python3
fi
export HARBOR_TEST_MAINTENANCE_CHART="$tmp/maintenance.tgz"
export HARBOR_TEST_CHART="$tmp/harbor.tgz"
"$python" -B "$here/test_availability.py"
"$python" -B "$here/test_switchover.py"
"$python" -B "$here/test_failover.py"
"$python" -B "$here/test_dns.py"
"$python" -B "$here/test_backup.py"
