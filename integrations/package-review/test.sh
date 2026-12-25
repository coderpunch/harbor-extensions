#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")"
python=python3
if ! python3 -I -c 'import cryptography' 2>/dev/null; then
  python=/usr/bin/python3
fi
"$python" -I -B test_review.py
