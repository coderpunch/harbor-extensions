#!/usr/bin/env bash
# All custom Harbor components track the same source release.
set -euo pipefail
version=$(sed -nE 's/^source_version=(v[0-9]+\.[0-9]+\.[0-9]+)$/\1/p' scripts/prepare.sh)
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Missing Harbor release pin' >&2; exit 1; }
for component in core jobservice portal; do
  file=Dockerfile
  if [[ $component == portal ]]; then file=portal/Dockerfile; fi
  actual=$(sed -E 's/^FROM --platform=[$]BUILDPLATFORM /FROM /' "$file" |
    sed -nE "s|^FROM goharbor/harbor-$component:([^@]+)@sha256:[0-9a-f]{64} AS [a-z-]+$|\\1|p")
  if [[ $actual != "$version" ]]; then
    echo "Harbor $component pin '$actual' does not match source $version" >&2
    exit 1
  fi
done
echo "$version"
