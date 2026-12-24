#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export CGO_ENABLED=0 GOTOOLCHAIN=local
if [[ -n "$(gofmt -l ./*.go)" ]]; then
  gofmt -d ./*.go
  exit 1
fi
go mod download
go mod verify
go vet -mod=readonly -tags=integration ./...
go test -mod=readonly -timeout 60s -count=1 ./...
binary="$(mktemp)"
trap 'rm -- "$binary"' EXIT
go build -mod=readonly -trimpath -o "$binary" .
"$binary" --help
