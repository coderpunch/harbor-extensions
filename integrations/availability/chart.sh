#!/usr/bin/env bash
# Fetch and verify the exact upstream package used by the offline render checks.
set -euo pipefail
if (( $# != 1 )); then
  echo "usage: chart.sh OUTPUT.tgz" >&2
  exit 2
fi
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
if [[ -n ${HARBOR_CHART_TGZ:-} ]]; then
  cp -- "$HARBOR_CHART_TGZ" "$tmp"
else
  curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 90 --retry 3 \
    https://helm.goharbor.io/harbor-1.20.0.tgz -o "$tmp"
fi
echo "6b7caf06c86ea94ef00aa6519769b48f634ecc3375ac68db4af724638bd03ae2  $tmp" | sha256sum --check --status
cp -- "$tmp" "$1"
