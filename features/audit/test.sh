#!/usr/bin/env bash
set -euo pipefail
go test "$@" ./pkg/cpaudit ./pkg/auditext
