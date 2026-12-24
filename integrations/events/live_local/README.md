# Local event delivery tests

Run these optional tests on an isolated Linux x86-64 development machine.
They use real Kafka and OpenSearch servers, Google's official Pub/Sub
emulator and the community ElasticMQ implementation of the SQS API. All
listeners bind to loopback. Each test creates temporary storage and removes
it after shutdown. No Docker daemon, Kubernetes cluster, cloud account or
credentials are needed.

## Prepare the machine

Use Python 3.12 or later, tar, Go 1.26 or later and a JDK 21 installation
with `keytool`. Set `JAVA_HOME` to the JDK directory. Use an ordinary,
unprivileged account. Provide about 2 GiB of temporary storage and a
temporary filesystem that permits running the extracted binaries.

Run `go mod download` in `integrations/events` to cache the pinned dependencies
before disconnecting from the network. Put these four release files in one
directory using the original filenames. The launchers verify each archive
against a pinned checksum before execution. They never download packages.

| Service | Package |
| --- | --- |
| Apache Kafka 4.3.2 | [kafka_2.13-4.3.2.tgz](https://downloads.apache.org/kafka/4.3.2/kafka_2.13-4.3.2.tgz) or the [Apache archive](https://archive.apache.org/dist/kafka/4.3.2/kafka_2.13-4.3.2.tgz) |
| Google Pub/Sub emulator 0.8.38 | [google-cloud-sdk-pubsub-emulator-20261106082013.tar.gz](https://dl.google.com/dl/cloudsdk/channels/rapid/components/google-cloud-sdk-pubsub-emulator-20261106082013.tar.gz) |
| ElasticMQ 1.6.15 | [elasticmq-server-1.6.15.jar](https://s3-eu-west-1.amazonaws.com/softwaremill-public/elasticmq-server-1.6.15.jar) |
| OpenSearch 3.3.2, minimal Linux x64 | [opensearch-min-3.3.2-linux-x64.tar.gz](https://artifacts.opensearch.org/releases/core/opensearch/3.3.2/opensearch-min-3.3.2-linux-x64.tar.gz) |

## Run the suite

From `integrations/events` run the following command with the local package
directory. The Go tests in this suite require the `integration` build tag
and the ports selected by the launchers. The normal `./test.sh` checks
that these tests compile without starting the services.

```sh
packages=/absolute/path/to/packages
./live_local/run.sh "$packages"
```

To repeat only one test use the corresponding command below.

```sh
KAFKA_TGZ="$packages/kafka_2.13-4.3.2.tgz" python3 -I -B live_local/kafka.py
python3 -I -B live_local/pubsub.py "$packages/google-cloud-sdk-pubsub-emulator-20261106082013.tar.gz"
python3 -I -B live_local/services.py sqs "$packages/elasticmq-server-1.6.15.jar"
python3 -I -B live_local/services.py opensearch "$packages/opensearch-min-3.3.2-linux-x64.tar.gz"
```

## What each success proves

* **Kafka** uses a single-node KRaft cluster, a temporary server certificate
  and temporary SCRAM-SHA-512 credentials. The standalone bridge accepts two
  pushes and filters a pull. Kafka's console consumer independently checks the
  original payloads and SHA-256 keys. The broker offset must be exactly two
  and the disk queue must drain.
* **Pub/Sub** first tries to publish before the topic exists. The expected
  404 produces a retry log. The test creates a topic and a subscription,
  retries the persisted event, pulls the original bytes and event ID, and
  acknowledges the message. Only the test transport redirects the Google
  REST URL to loopback. This does not exercise Google ADC, IAM or quotas.
* **SQS** exercises AWS SDK v2 against local ElasticMQ with throwaway
  credentials. The test creates a standard queue and a FIFO queue. It checks
  delivery, event attributes, FIFO group and deduplication IDs, duplicate
  suppression, receipt handles and deletion. ElasticMQ is an independent
  SQS-compatible server. AWS authorization and the regional endpoints still
  require separate verification in an authorized environment.
* **OpenSearch** uses a temporary TLS reverse proxy in front of the local
  minimal engine. A push, same-second delete, stale retry and later re-push
  must produce the expected artifact versions, deletion flags, and exactly
  three distinct archive documents. OpenSearch performs the real writes and
  version conflict checks. This test omits production access policies and
  does not test an Elasticsearch server.
