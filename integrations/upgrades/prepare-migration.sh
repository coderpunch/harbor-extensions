#!/usr/bin/env bash
# Download the narrow, audited chart pair and schema review input.
set -euo pipefail
dest=${1:?provide an empty private output directory}
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() {
    local cache=$1 url=$2 sha=$3 file=$4
    if [[ -n "$cache" ]]; then
        cp -- "$cache" "$tmp/$file"
    else
        curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 90 --retry 3 \
            "$url" -o "$tmp/$file"
    fi
    printf '%s  %s\n' "$sha" "$tmp/$file" | sha256sum --check --status
}

fetch "${HARBOR_PREVIOUS_CHART_TGZ:-}" https://helm.goharbor.io/harbor-1.19.5.tgz \
    ee2a33740216ef8bd79f994b6b81fbedf0c64480ff40bb146f83475beffa9eb0 source.tgz
fetch "${HARBOR_MIGRATION_SQL:-}" \
    https://raw.githubusercontent.com/goharbor/harbor/e69b1bfab9c945cdbddf74d04d19200011108af0/make/migrations/postgresql/0190_2.16.0_schema.up.sql \
    0ccc3259774c99435b0184f60c5ef04494972d95f10ed4d52fbd5fcbcabc6d1e 190.sql
"$here/../availability/chart.sh" "$tmp/harbor.tgz"
# Never overwrite an existing input.
umask 077
mkdir -p -- "$dest"
for file in source.tgz 190.sql harbor.tgz; do
    (set -o noclobber; cat "$tmp/$file" >"$dest/$file")
done
