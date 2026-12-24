#!/usr/bin/env bash
set -euo pipefail
go test "$@" ./pkg/cporg ./server/middleware/repoproxy
