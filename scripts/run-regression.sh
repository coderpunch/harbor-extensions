#!/usr/bin/env bash
# Run one scenario per fresh network namespace. Do not pass runner credentials.
set -euo pipefail
dest=$(realpath "${1:?prepared directory}")
scenario=${2:?scenario}
case $scenario in
  registry|availability|tenancy) test_file="integrations/regression/$scenario/check.py"; extra=() ;;
  audit) test_file=integrations/regression/audit/check.py; extra=() ;;
  durable) test_file=integrations/regression/audit/durable.py; extra=() ;;
  receipts) test_file=integrations/regression/audit/receipts.py; extra=(--events "$dest/events") ;;
  scanner) test_file=integrations/regression/scanner/check.py; extra=(--jobservice "$dest/jobservice" --scanner "$dest/scanner") ;;
  admin-roles) test_file=integrations/regression/browser/admin_roles.py; extra=(--keycloak "$dest/keycloak" --portal "$dest/portal") ;;
  model) test_file=integrations/regression/jobs/model.py; extra=(--jobservice "$dest/jobservice") ;;
  saml) test_file=integrations/regression/saml/check.py; extra=(--keycloak "$dest/keycloak" --portal "$dest/portal") ;;
  capture) test_file=integrations/availability/test_capture_live.py; extra=() ;;
  catalog|catalog-extended)
    test_file=integrations/regression/catalog/check.py
    extra=(--report "$dest/$scenario.json")
    if [[ $scenario == catalog-extended ]]; then extra+=(--profile extended); fi
    ;;
  nodes|nodes-stress)
    test_file=integrations/regression/nodes/check.py
    extra=(--assets "$dest/nodes" --report "$dest/$scenario.json")
    if [[ $scenario == nodes-stress ]]; then extra+=(--profile stress); fi
    ;;
  cluster) test_file=integrations/regression/cluster/check.py; extra=(--report "$dest/cluster.json") ;;
  linked) test_file=integrations/linked-replication/live.py; extra=() ;;
  recovery) test_file=integrations/availability/drill.py; extra=(--report "$dest/recovery.json") ;;
  scale|scale-stress)
    profile=smoke
    if [[ $scenario == scale-stress ]]; then profile=stress; fi
    test_file=integrations/regression/scale/check.py
    extra=(--profile "$profile" --report "$dest/scale-$profile.json")
    ;;
  schema|portal) test_file=; extra=() ;;
  browser) test_file=integrations/regression/browser/check.py; extra=(--portal "$dest/portal") ;;
  jobs) test_file=integrations/regression/jobs/check.py; extra=(--jobservice "$dest/jobservice") ;;
  identity) test_file=integrations/access/acceptance/run.py; extra=(--keycloak "$dest/keycloak") ;;
  *) echo 'Unknown regression scenario' >&2; exit 2 ;;
esac
(( EUID != 0 ))
if [[ $scenario == portal ]]; then
  # The isolated shell receives the extracted Portal path as its first argument.
  # shellcheck disable=SC2016
  exercise=(/bin/bash -ec '
    node --test --test-concurrency=1 portal/test/*.test.mjs
    node portal/test/browser.mjs "$1"
    node portal/test/swagger-browser.mjs "$1"
  ' -- "$dest/portal")
elif [[ $scenario == schema ]]; then
  exercise=(/usr/bin/python3 -I -B -u integrations/upgrades/drill_schema.py --target "$dest/migrations")
else
  exercise=(/usr/bin/python3 -I -B -u "$test_file" --core "$dest/core" --migrations "$dest/migrations" "${extra[@]}")
fi
# Limit the process tree to loopback and drop supplementary groups before testing.
sudo /usr/bin/unshare --net --pid --fork --kill-child --mount-proc /bin/bash -ec '
  ip link set lo up
  exec setpriv --reuid="$1" --regid="$2" --clear-groups --no-new-privs env -i "${@:3}"
' -- "$(id -u)" "$(id -g)" \
  HOME="$dest" LANG=C.UTF-8 JAVA_HOME="$JAVA_HOME_21_X64" \
  NODE_PATH="$dest/node_modules" CHROMIUM_PATH="$(command -v google-chrome)" \
  PATH="$dest/bin:/usr/lib/postgresql/16/bin:$(dirname "$(command -v node)"):/usr/bin:/bin" \
  "${exercise[@]}"
