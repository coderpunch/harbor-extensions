#!/usr/bin/env bash
set -euo pipefail
cd harbor/src
flags=(-mod=readonly -buildvcs=false -trimpath "-tags=include_oss,include_gcs")
case ${1:-} in
  test)
    for suite in ../../features/*/test.sh; do
      echo "Testing $suite"
      bash "$suite" "${flags[@]}"
    done
    ;;
  amd64|arm64)
    pkg=github.com/goharbor/harbor/src/pkg/version
    ldflags="-w -s -X $pkg.GitCommit=$(git rev-parse --short=8 HEAD) -X $pkg.ReleaseVersion=$(cat ../VERSION)"
    GOOS=linux GOARCH="$1" go build "${flags[@]}" -ldflags "$ldflags" -o ../../harbor_core ./core
    GOOS=linux GOARCH="$1" go build "${flags[@]}" -ldflags "-s -w" -o ../../harbor_jobservice ./jobservice
    ;;
  *) echo 'Expected test, amd64 or arm64' >&2; exit 2 ;;
esac
