#!/usr/bin/env bash
# Ubuntu 24.04 amd64. Run after scripts/prepare-regression.sh updates the APT index.
set -euo pipefail
umask 077
dest=${1:?new asset directory}
[[ $dest == /* && $(dpkg --print-architecture) == amd64 ]]
(( EUID != 0 ))
if ! command -v qemu-system-x86_64 >/dev/null || ! command -v cpio >/dev/null || [[ ! -x /usr/bin/socat ]]; then
    sudo apt-get -qq install -y --no-install-recommends qemu-system-x86 cpio socat
fi
mkdir "$dest"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
# APT checks package hashes against its authenticated index. Select Ubuntu's
# signed virtual-machine kernel without installing it on the runner.
apt-get -qq download busybox-static linux-image-virtual
image=$(dpkg-deb -f linux-image-virtual_*.deb Depends)
[[ $image =~ ^linux-image-[0-9]+\.[0-9]+\.[0-9]+-[0-9]+-generic$ ]]
apt-get -qq download "$image"
dpkg-deb -x "${image}"_*.deb kernel
dpkg-deb -x busybox-static_*.deb userland
install -m 600 "kernel/boot/vmlinuz-${image#linux-image-}" "$dest/vmlinuz"
install -m 700 userland/usr/bin/busybox "$dest/busybox"
for deb in *.deb; do
    dpkg-deb -f "$deb" Package Version
done
qemu-system-x86_64 --version
(cd "$dest" && sha256sum vmlinuz busybox)
