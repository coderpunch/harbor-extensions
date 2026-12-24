#!/usr/bin/env bash
set -euo pipefail
go test "$@" ./pkg/cpdatabase
# The upstream DAO tests connect to a database. Compile the integration
# separately so the extension checks never contact an operator's database.
go build "$@" ./common/dao
