#!/usr/bin/env bash
# Run from the clean builder working directory, with the overlay still absent.
set -euo pipefail
version=$(sed -nE 's|^FROM goharbor/harbor-core:(v[0-9]+\.[0-9]+\.[0-9]+)@sha256:[0-9a-f]{64}$|\1|p' Dockerfile)
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
# Renovate updates the source ref and the runtime image together.
source_version=v2.16.0
commit=e69b1bfab9c945cdbddf74d04d19200011108af0
[[ $version == "$source_version" ]] || {
  echo "Harbor runtime $version does not match source $source_version" >&2
  exit 1
}
git clone --depth 1 --single-branch --branch "$version" https://github.com/goharbor/harbor.git harbor
cd harbor
[[ $(git rev-parse HEAD) == "$commit" && $(cat VERSION) == "$version" ]] || {
  echo 'Harbor source commit, VERSION and runtime image must agree' >&2
  exit 1
}
# Apply each feature's patches to the result of the previous patch.
export LC_ALL=C
for feature in ../features/*/; do
  test -f "${feature}test.sh" || { echo "Missing tests for $feature" >&2; exit 1; }
  for patch in "$feature"*.patch; do
    [[ -f $patch ]] || continue
    echo "Checking and applying $patch"
    git apply --check "$patch"
    git apply "$patch"
  done
done
swagger generate server --template-dir="$PWD/tools/swagger/templates" --exclude-main \
  --additional-initialism=CVE --additional-initialism=GC --additional-initialism=OIDC \
  -f api/v2.0/swagger.yaml -A harbor --target src/server/v2.0
