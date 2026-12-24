#!/usr/bin/env bash
# Exercise real offline Cosign v3 bundles with Kyverno and a loopback-only OCI registry.
set -euo pipefail
umask 077
dir=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
registry_pid=
cleanup() {
  if [[ -n $registry_pid ]]; then
    kill "$registry_pid" 2>/dev/null || true
    wait "$registry_pid" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT
cd "$work"
export HOME="$work/home" DOCKER_CONFIG="$work/docker" COSIGN_PASSWORD=''
mkdir -p "$HOME" "$DOCKER_CONFIG"
export HTTP_PROXY=http://127.0.0.1:1 HTTPS_PROXY=http://127.0.0.1:1 NO_PROXY=127.0.0.1
crane registry serve --address 127.0.0.1:0 >registry.log 2>&1 &
registry_pid=$!
for _ in {1..100}; do
  grep -q 'serving on port' registry.log && break
  sleep .05
done
port=$(awk '/serving on port/ {print $NF;exit}' registry.log)
[[ $port =~ ^[0-9]+$ ]]
host="127.0.0.1:$port"
repo="$host/secure/team/fixture"
builder=https://example.org/test-builder
cosign generate-key-pair
cosign signing-config create --out offline.json
signer=(--yes --signing-config offline.json --key cosign.key)
render() {
  python3 "$dir/render.py" --scope "$host/secure" --builder "$1" --public-key "$2" > policy.yaml
}

expect() {
  local outcome=$1 image=$2 detail=$3 section=${4:-containers}
  cat >pod.yaml <<POD
apiVersion: v1
kind: Pod
metadata:
  name: demo
  namespace: fixtures
spec:
  $section:
    - name: fixture
      image: "$image"
POD
  if [[ $section != containers ]]; then
    printf '  containers:\n    - name: main\n      image: "%s/other/skip:tag"\n' "$host" >>pod.yaml
  fi
  local result=allow
  kyverno apply policy.yaml --registry -r pod.yaml --explain >report 2>&1 || result=deny
  if [[ $result != "$outcome" ]] || ! grep -qF "$detail" report; then
    cat report >&2
    echo "Expected $outcome for $image ($detail)" >&2
    exit 1
  fi
  echo "PASS $result $detail"
}

printf 'test\n' > layer
tar -cf layer.tar layer
crane append --oci-empty-base -f layer.tar -t "$repo:test"
image="$repo@$(crane digest "$repo:test")"
render "$builder" cosign.pub
expect deny "$image" 'valid signature'
printf '{"buildDefinition":{"buildType":"https://example.org/test"},"runDetails":{"builder":{"id":"%s"}}}\n' "$builder" >provenance.json
printf '{"spdxVersion":"SPDX-2.3","packages":[{"name":"fixture"}]}\n' >spdx.json
cosign attest "${signer[@]}" --type https://slsa.dev/provenance/v1 --predicate provenance.json "$image"
expect deny "$image" 'valid signature'
cosign sign "${signer[@]}" "$image"
expect deny "$image" 'signed SPDX'
cosign attest "${signer[@]}" --type https://spdx.dev/Document --predicate spdx.json "$image"
expect allow "$image" 'all 5 validations passed'
expect allow "$image" 'checked  initContainers' initContainers
expect deny "$repo:test" 'does not have a digest'
render https://example.org/untrusted cosign.pub
expect deny "$image" 'unexpected builder' initContainers
expect deny "$image" 'unexpected builder' ephemeralContainers
# Verify that a signed but empty inventory is insufficient.
render "$builder" cosign.pub
empty_repo="$host/secure/empty"
crane append --oci-empty-base -f layer.tar -t "$empty_repo:test"
empty="$empty_repo@$(crane digest "$empty_repo:test")"
cosign sign "${signer[@]}" "$empty"
cosign attest "${signer[@]}" --type https://slsa.dev/provenance/v1 --predicate provenance.json "$empty"
printf '{"spdxVersion":"SPDX-2.3","packages":[]}\n' >empty.json
cosign attest "${signer[@]}" --type https://spdx.dev/Document --predicate empty.json "$empty"
expect deny "$empty" 'must list packages'
cosign generate-key-pair --output-key-prefix another
render "$builder" another.pub
expect deny "$image" 'valid signature'
python3 "$dir/render.py" --scope "$host/secure" --builder "$builder" \
  --github-workflow 'https://github.com/example/demo/.github/workflows/build.yml@refs/heads/main' >policy.yaml
expect allow "$host/other/skip:tag" 'not matched by matchImageReferences'
