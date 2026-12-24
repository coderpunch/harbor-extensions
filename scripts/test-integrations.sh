#!/usr/bin/env bash
set -euo pipefail
scripts/version.sh
node --test portal/test/*.test.mjs
python3 -B deploy/policy/test_render.py
python3 -B -m unittest discover -s tests/evidence
for suite in integrations/*/test.sh; do
  echo "Checking $suite"
  bash "$suite"
done
