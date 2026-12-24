#!/usr/bin/env bash
set -euo pipefail

dir=jobservice/period
mapfile -t files < <(find "$dir" -maxdepth 1 -name '*.go' ! -name '*_test.go' | sort)
go test "$@" "${files[@]}" "$dir/spread_test.go"
