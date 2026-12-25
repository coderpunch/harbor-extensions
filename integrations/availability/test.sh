#!/usr/bin/env bash
# No kubeconfig or Harbor credentials needed. Optional drills stay on loopback.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$here/chart.sh" "$tmp/harbor.tgz"
python=python3
if ! python3 -c 'import yaml' 2>/dev/null; then
  # Ubuntu includes python3-yaml with its system interpreter.
  python=/usr/bin/python3
fi
export HARBOR_TEST_CHART="$tmp/harbor.tgz"
"$python" -B "$here/test_availability.py"
"$python" -B "$here/test_switchover.py"
"$python" -B "$here/test_proxy_plan.py"
"$python" -B "$here/test_failover.py"
"$python" -B "$here/test_witness.py"
"$python" -B "$here/test_evidence_server.py"
"$python" -B "$here/test_recover_region.py"
"$python" -B "$here/test_dns.py"
"$python" -B "$here/test_backup.py"
"$python" -B "$here/test_capture.py"
"$python" -B "$here/test_region_controller.py"
"$python" -B "$here/test_ha_controller.py"
"$python" -B "$here/test_s3_export.py"
