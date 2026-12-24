#!/usr/bin/env bash
set -euo pipefail
HARBOR_PACKAGE_GO_TEST=1 go test "$@" ./pkg/cppackages
