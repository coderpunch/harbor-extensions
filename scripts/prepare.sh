#!/usr/bin/env bash
# Run from the clean builder working directory, with the overlay still absent.
set -euo pipefail
version=$(sed -nE 's|^FROM goharbor/harbor-core:(v[0-9]+\.[0-9]+\.[0-9]+)@sha256:[0-9a-f]{64}$|\1|p' Dockerfile)
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
# Update with the runtime image pin after verifying the upstream release.
commit=e69b1bfab9c945cdbddf74d04d19200011108af0
git clone --depth 1 --single-branch --branch "$version" https://github.com/goharbor/harbor.git harbor
cd harbor
[[ $(git rev-parse HEAD) == "$commit" && $(cat VERSION) == "$version" ]] || {
  echo 'Harbor source commit, VERSION and runtime image must agree' >&2
  exit 1
}
git apply --check ../patches/harbor.patch
git apply ../patches/harbor.patch
swagger generate server --template-dir="$PWD/tools/swagger/templates" --exclude-main \
  --additional-initialism=CVE --additional-initialism=GC --additional-initialism=OIDC \
  -f api/v2.0/swagger.yaml -A harbor --target src/server/v2.0
