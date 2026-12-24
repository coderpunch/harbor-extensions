#!/usr/bin/env bash
set -euo pipefail
go test "$@" ./pkg/workloadidentity
# The upstream package TestMain migrates a PostgreSQL database. Compile all
# production middleware files with only the isolated workload tests.
dir=server/middleware/security
mapfile -t files < <(find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go' | sort)
go test "$@" "${files[@]}" "$dir/workload_test.go"
