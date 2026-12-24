#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
python3 -I -B reconcile.py validate policy.example.json
python3 -I -B test.py
python3 -I -B brokers/test.py
