#!/usr/bin/env bash
set -euo pipefail
scripts/version.sh
node --test portal/test/*.test.mjs
python3 -B deploy/policy/test_render.py
python3 -B -m unittest discover -s tests/evidence
python3 -B -m unittest discover -s tests/scans
python3 -I -B scripts/test_portal_inventory.py
python3 -I -B features/audit/test_reconcile.py
python3 -B -m unittest discover -s tests/alerts
python3 -B -m unittest discover -s tests/maintenance
python3 -I -B integrations/regression/scale/test_scale.py
python3 -I -B integrations/regression/cluster/test_cluster.py
python3 -I -B integrations/regression/catalog/test_catalog.py
python3 -I -B integrations/regression/nodes/test_nodes.py
for suite in integrations/*/test.sh; do
  echo "Checking $suite"
  bash "$suite"
done
