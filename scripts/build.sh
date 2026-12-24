#!/usr/bin/env bash
set -euo pipefail
cd harbor/src
flags=(-mod=readonly -buildvcs=false -trimpath "-tags=include_oss,include_gcs")
case ${1:-} in
  test)
    go test "${flags[@]}" ./pkg/workloadidentity
    # The upstream package TestMain migrates a PostgreSQL database. Compile all
    # production middleware files with only the isolated workload tests.
    dir=server/middleware/security
    mapfile -t files < <(find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go' | sort)
    go test "${flags[@]}" "${files[@]}" "$dir/workload_test.go"
    ;;
  amd64|arm64)
    pkg=github.com/goharbor/harbor/src/pkg/version
    ldflags="-w -s -X $pkg.GitCommit=$(git rev-parse --short=8 HEAD) -X $pkg.ReleaseVersion=$(cat ../VERSION)"
    GOOS=linux GOARCH="$1" go build "${flags[@]}" -ldflags "$ldflags" -o ../../harbor_core ./core
    ;;
  *) echo 'Expected test, amd64 or arm64' >&2; exit 2 ;;
esac
