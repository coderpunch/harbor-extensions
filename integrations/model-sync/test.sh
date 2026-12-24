#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
bash -n install-oras.sh
exec python3 -I -B -m unittest discover -s . -p 'test_model_sync.py' -v
