#!/usr/bin/env bash
# Install the verified Linux ORAS binary into an existing directory on PATH.
set -euo pipefail
version=1.5.0
case "$(uname -sm)" in
    'Linux x86_64')
        arch=amd64
        digest=a3f9600ede822fa0eacc1160cb27243c1253f62cf2ddada7bebe203c551e6bb6 ;;
    'Linux aarch64')
        arch=arm64
        digest=26a0cc897d9237b828c997b767d096798cdb46184183e20765d623edaf3eba95 ;;
    *) echo "Expected Linux on amd64 or arm64" >&2; exit 1 ;;
esac
[[ $# == 1 && -d "$1" && ! -e "$1/oras" ]] || {
    echo "Provide an existing installation directory without an oras binary" >&2
    exit 1
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
url="https://github.com/oras-project/oras/releases/download/v$version/oras_${version}_linux_${arch}.tar.gz"
curl --proto '=https' --proto-redir '=https' -fsSL --max-time 180 -o "$work/oras.tar.gz" "$url"
printf '%s  %s\n' "$digest" "$work/oras.tar.gz" | sha256sum --check
tar -xzf "$work/oras.tar.gz" -C "$work" oras
install -m 755 "$work/oras" "$1/oras"
