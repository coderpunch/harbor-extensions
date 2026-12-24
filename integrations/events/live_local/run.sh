#!/usr/bin/env bash
# Opt-in only. All releases and Go dependencies must already be present.
set -euo pipefail
: "${JAVA_HOME:?set JAVA_HOME to a JDK 21 installation}"
packages="$(cd "${1:?supply a directory of local release packages}" && pwd)"
cd "$(dirname "$0")"
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local
export KAFKA_TGZ="$packages/kafka_2.13-4.3.2.tgz"
python3 -I -B kafka.py
python3 -I -B pubsub.py "$packages/google-cloud-sdk-pubsub-emulator-20261106082013.tar.gz"
python3 -I -B services.py sqs "$packages/elasticmq-server-1.6.15.jar"
python3 -I -B services.py opensearch "$packages/opensearch-min-3.3.2-linux-x64.tar.gz"
