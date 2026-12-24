#!/usr/bin/env bash
# Select exact upstream inputs. The source version must match the installed release.
set -euo pipefail
dest=${1:?provide an empty private output directory}
version=${2:-2.15.5}
(( $# <= 2 )) || { echo "usage: prepare-migration.sh OUTPUT [SOURCE_VERSION]" >&2; exit 2; }
here=$(cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
umask 077

python3 -I -B "$here/stock.py" "$version" >"$tmp/inputs"
files=()
while read -r file name url sha; do
    cache=
    case "$file" in
        source.tgz) cache=${HARBOR_PREVIOUS_CHART_TGZ:-} ;;
        190.sql) cache=${HARBOR_MIGRATION_SQL:-} ;;
    esac
    if [[ -n "$cache" ]]; then
        cp -- "$cache" "$tmp/$file"
    elif [[ -n "${HARBOR_STOCK_CACHE:-}" ]]; then
        cp -- "$HARBOR_STOCK_CACHE/$name" "$tmp/$file"
    else
        curl -qfsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 90 --retry 3 \
            "$url" -o "$tmp/$file"
    fi
    printf '%s  %s\n' "$sha" "$tmp/$file" | sha256sum --check --status
    files+=("$file")
done <"$tmp/inputs"
"$here/../availability/chart.sh" "$tmp/harbor.tgz"
if [[ "$version" == 2.16.0 ]]; then
    cp "$tmp/harbor.tgz" "$tmp/source.tgz"
    files+=(source.tgz)
fi
# Never overwrite an existing input.
mkdir -p -- "$dest"
for file in "${files[@]}" harbor.tgz; do
    (set -o noclobber; cat "$tmp/$file" >"$dest/$file")
done
