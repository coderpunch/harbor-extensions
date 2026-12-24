#!/usr/bin/env bash
set -euo pipefail
go test "$@" ./pkg/cpschema1 ./pkg/cpchallenge ./pkg/distribution ./controller/health
# Only use the local registry and HTTP fixtures in the upstream adapter tests.
go test "$@" -run '^Test(Initialize_.*|IsTarget_.*|Auth|_getRealmService)$' \
  ./pkg/registry/auth ./pkg/reg/adapter/azurecr ./pkg/reg/adapter/volcenginecr
go test "$@" -count=1 -run "^TestDistributionIndexCache$" ./controller/proxy
