#!/usr/bin/env bash
# Prepare dependencies on a fresh ubuntu-24.04 hosted runner before removing networking.
set -euo pipefail
dest=${1:?destination}
mode=${2:-all}
[[ $mode == all || $mode == core ]]
mkdir -p "$dest"/{bin,portal,keycloak,node_modules/playwright-core}
sudo apt-get -qq update
sudo apt-get -qq install -y --no-install-recommends postgresql-16 redis-server skopeo \
  bind9-dnsutils bind9-utils gnupg python3-requests python3-cryptography python3-jwt python3-bcrypt python3-paramiko
# Extract the runner's Ubuntu BIND binaries without starting a host DNS daemon.
# Only the disposable loopback namespace runs named, on an unprivileged port.
(
  cd "$dest"
  apt-get -qq download bind9
  dpkg-deb -x bind9_*.deb bind
  install -m 755 bind/usr/sbin/{named,tsig-keygen} bin/
  bin/named -v
)
if [[ $mode == all ]]; then
  command -v google-chrome
  command -v node
  test -x "$JAVA_HOME_21_X64/bin/java"

  # Fetch only public binaries. Verify each archive before extracting it.
  curl -fsSL --retry 3 --proto '=https' \
    https://github.com/keycloak/keycloak/releases/download/26.8.4/keycloak-26.8.4.tar.gz -o "$dest/keycloak.tgz"
  echo "2668ac3b86df262d3ee1356ab90610606d2648ef7f0cce7b718d62be52e9f9cd  $dest/keycloak.tgz" | sha256sum -c -
  tar -xzf "$dest/keycloak.tgz" --strip-components=1 -C "$dest/keycloak"
fi
curl -fsSL --retry 3 --proto '=https' \
  https://github.com/distribution/distribution/releases/download/v3.1.5/registry_3.1.5_linux_amd64.tar.gz -o "$dest/registry.tgz"
echo "7f3a513972b879e16d3dda6f95699b71504c953f27516894c76c025472c1808b  $dest/registry.tgz" | sha256sum -c -
tar -xzOf "$dest/registry.tgz" registry > "$dest/bin/docker-registry"
chmod 755 "$dest/bin/docker-registry"
if [[ $mode == all ]]; then
  curl -fsSL --retry 3 --proto '=https' \
    https://registry.npmjs.org/playwright-core/-/playwright-core-1.66.1.tgz -o "$dest/playwright.tgz"
  expected='lP5efAl+gYWinAxY57w9Nmrx84KG5xTxwNkMp+wygEFVXHLLjSIoVqRqW0DgJlLcTdr4qOKjyiyMb3tLHxJBAg=='
  [[ $(openssl dgst -sha512 -binary "$dest/playwright.tgz" | base64 -w0) == "$expected" ]]
  tar -xzf "$dest/playwright.tgz" --strip-components=1 -C "$dest/node_modules/playwright-core"

fi

# Copy the actual packaged assets without running image entrypoints on the host.
components=(core)
if [[ $mode == all ]]; then components+=(jobservice portal); fi
for component in "${components[@]}"; do
  dir="release-out/$component"
  archive="oci-archive:$dir/image.tar"
  skopeo inspect --raw "$archive" > "$dest/$component.index"
  [[ $(skopeo manifest-digest "$dest/$component.index") == "$(<"$dir/digest")" ]]
  image="harbor-regression-$component:local"
  skopeo --override-arch amd64 copy "$archive" "docker-daemon:$image"
  id=$(docker create --network none "$image")
  trap 'docker rm -fv "$id" >/dev/null' EXIT
  case $component in
    core)
      docker cp "$id:/harbor/harbor_core" "$dest/core"
      docker cp "$id:/harbor/migrations/postgresql" "$dest/migrations"
      ;;
    jobservice) docker cp "$id:/harbor/harbor_jobservice" "$dest/jobservice" ;;
    portal) docker cp "$id:/usr/share/nginx/html/." "$dest/portal/" ;;
  esac
  docker rm -fv "$id" >/dev/null
  trap - EXIT
done
# This maintenance archive supplies the original 2.15.5 migrations. Build
# the successor tree separately for the upgrade rehearsal. The SQL runner
# checks both complete release manifests before starting PostgreSQL.
if [[ $mode == all ]]; then
  mkdir "$dest/target-migrations"
  cp "$dest/migrations/"*.up.sql "$dest/target-migrations/"
  sql="$dest/target-migrations/0190_2.16.0_schema.up.sql"
  curl -qfsSL --retry 3 --connect-timeout 15 --max-time 90 --proto '=https' --proto-redir '=https' \
    https://raw.githubusercontent.com/goharbor/harbor/e69b1bfab9c945cdbddf74d04d19200011108af0/make/migrations/postgresql/0190_2.16.0_schema.up.sql \
    -o "$sql"
  echo "0ccc3259774c99435b0184f60c5ef04494972d95f10ed4d52fbd5fcbcabc6d1e  $sql" | sha256sum -c -
fi
sha256sum "$dest/core"
if [[ $mode == all ]]; then sha256sum "$dest/jobservice" "$dest/portal/index.html"; fi
