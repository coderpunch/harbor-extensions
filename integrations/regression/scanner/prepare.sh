#!/usr/bin/env bash
# Run after scripts/prepare-regression.sh, before the loopback-only trial.
set -euo pipefail
dest=${1:?prepared directory}
test -x "$dest/jobservice"
scripts/install-trivy.sh "$dest/bin"
scripts/install-cosign.sh "$dest/bin"

# Harbor v2.16.0, linux/amd64. Copy the adapter without running the entrypoint.
image=docker.io/goharbor/trivy-adapter-photon@sha256:36ab1b63ba2ac230e7f9f5d2725fe999a27b1fc270b7b5ae1419fd8f46b0b969
docker pull --platform linux/amd64 "$image"
id=$(docker create --network none "$image")
trap 'docker rm -fv "$id" >/dev/null' EXIT
docker cp "$id:/home/scanner/bin/scanner-trivy" "$dest/bin/scanner-trivy"
printf '%s  %s\n' 9e420ffcce80a2f6be83f80295ded6c2a10f5b1a7a0d0a8bd19d41610f6ae631 "$dest/bin/scanner-trivy" | sha256sum -c -
chmod 755 "$dest/bin/scanner-trivy"

# Use the actual vulnerability database, with no updates during the trial.
"$dest/bin/trivy" image --cache-dir "$dest/scanner" --download-db-only --no-progress \
  --db-repository mirror.gcr.io/aquasec/trivy-db:2 \
  --db-repository ghcr.io/aquasecurity/trivy-db:2
sha256sum "$dest/scanner/db/trivy.db"
