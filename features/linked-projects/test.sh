#!/usr/bin/env bash
set -euo pipefail
go test "$@" ./pkg/cplinks ./server/middleware/cplinks
