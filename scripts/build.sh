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
    # Inspect what actually linked, including transitive dependencies and replacements.
    # Upstream registryctl is a different executable outside these builds.
    for binary in ../../harbor_core ../../harbor_jobservice; do
      go version -m "$binary" | awk '
        $1 == "dep" || $1 == "=>" {
          if ($2 == "github.com/docker/distribution" ||
              $2 == "github.com/distribution/distribution") legacy = 1
          if ($2 == "github.com/distribution/distribution/v3" &&
              $3 == "v3.1.5" && $4 ~ /^h1:/) pinned = 1
        }
        END { exit (legacy || !pinned) }
      ' || { echo "Unexpected Distribution dependency in $binary" >&2; exit 1; }
    done
    ;;
  *) echo 'Expected test, amd64 or arm64' >&2; exit 2 ;;
esac
