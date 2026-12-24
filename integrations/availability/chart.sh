#!/usr/bin/env bash
# Only the two reviewed upstream package and app version pairs are accepted.
set -euo pipefail
if (( $# < 1 || $# > 2 )); then
  echo "usage: chart.sh OUTPUT.tgz [v2.15.5|v2.16.0]" >&2
  exit 2
fi
case ${2-v2.16.0} in
  v2.15.5)
    version=1.19.5
    expected=ee2a33740216ef8bd79f994b6b81fbedf0c64480ff40bb146f83475beffa9eb0
    archive=${HARBOR_PREVIOUS_CHART_TGZ:-}
    ;;
  v2.16.0)
    version=1.20.0
    expected=6b7caf06c86ea94ef00aa6519769b48f634ecc3375ac68db4af724638bd03ae2
    archive=${HARBOR_CHART_TGZ:-}
    ;;
  *) echo "unsupported upstream version" >&2; exit 2 ;;
esac
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
if [[ -n $archive ]]; then
  cp -- "$archive" "$tmp"
else
  curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 90 --retry 3 \
    "https://helm.goharbor.io/harbor-$version.tgz" -o "$tmp"
fi
echo "$expected  $tmp" | sha256sum --check --status
cp -- "$tmp" "$1"
