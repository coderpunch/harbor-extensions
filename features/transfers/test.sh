#!/usr/bin/env bash
set -euo pipefail

go test "$@" ./pkg/cptransfer
dir=jobservice/period
mapfile -t files < <(find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go' | sort)
go test "$@" "${files[@]}" "$dir/remove_policy_test.go" "$dir/transfer_policy_test.go"
