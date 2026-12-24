# Harbor event bridge

Run this optional service beside Harbor. One authenticated Harbor webhook
can send each event to several destinations. Each destination has its own
filters, worker and persistent retry queue. Harbor Core needs no patch or
new credentials for the downstream systems.

## Build and test

Run these commands from `integrations/events` with Go 1.26 or newer. The
image builder pins Go 1.27.5.

```sh
./test.sh
docker buildx build --load -t harbor-events:local .
docker run --rm --network none harbor-events:local --help
```

Tests exercise HTTPS fan-out on loopback, authentication, filtering, disk
recovery after a failed delivery, queue limits, signing, HEC responses and
search indexing. Broker tests use a producer stub and in-memory HTTP
transports. They need no broker, cloud account, cluster or Harbor deployment.
Run `CGO_ENABLED=1 go test -race ./...` with a C compiler for the race check.

The [optional local integration suite](live_local/README.md) exercises
a Kafka broker, OpenSearch, the Google Pub/Sub emulator and an SQS-compatible
server. It runs separately using verified release packages on disk.

For a standalone process, copy [config.example.json](config.example.json)
to `config.json`. Keep only the intended destinations and replace the example
addresses. Supply secrets from the environment. Run the binary with a private
writable directory for the queue and a certificate trusted by Harbor.

```sh
go build -mod=readonly -o events .
./events -config config.json -db /var/lib/harbor-events/events.db \
  -listen :8443 -tls-cert /etc/harbor-events/tls.crt -tls-key /etc/harbor-events/tls.key
```

The default listener is HTTP on `127.0.0.1:8080` for a local TLS proxy. Use
both TLS flags for direct connections. Avoid exposing the bearer token on
unencrypted networks.

## Deploy to Kubernetes

[kubernetes.yaml](kubernetes.yaml) runs a single non-root process with a
read-only root filesystem, a private 2 GiB volume and an HTTPS ClusterIP
Service. The example enables just the signed webhook.

1. Choose the target namespace. The commands below use `harbor`. Replace
   `automation.example.org` in the ConfigMap with the intended HTTPS receiver
   and review the event filters. For additional destinations use the settings
   below. Limit network access to Harbor job service on port 8443, cluster DNS
   and the required outbound endpoints.
2. Create a Secret named `harbor-events` in that namespace through your secret
   manager. Supply independent, random `HARBOR_WEBHOOK_TOKEN` and `SIGNING_KEY`
   values, each at least 32 characters. The Secret supplies environment
   variables. Add only the other credentials you will use.
3. Create TLS Secret `harbor-events-tls` with `tls.crt` and `tls.key`. The
   certificate must cover `harbor-events.harbor.svc` and its issuer must be
   trusted by Harbor's job service. Supply an image pull secret if your
   registry requires one. Choose an encrypted block storage class that
   supports fsync, file locking and memory mapping.
4. Use the verified image **index digest** from the matching release. For a
   build you publish yourself, substitute your own repository and digest.

```bash
rendered="$(mktemp)"
image=ghcr.io/coderpunch/harbor-events
: "${EVENTS_DIGEST:?set the verified sha256 digest for this release}"
[[ "$EVENTS_DIGEST" =~ ^sha256:[0-9a-f]{64}$ ]] || exit 1
sed "s|image: ghcr.io/coderpunch/harbor-events:.*|image: $image@$EVENTS_DIGEST|" kubernetes.yaml \
  > "$rendered"
kubectl -n harbor diff -f "$rendered"
```

Review the changes. A diff exit code of 1 indicates differences. Apply
the rendered manifest only after checking the image and receiver address.

```sh
kubectl -n harbor apply -f "$rendered"
kubectl -n harbor rollout status deployment/harbor-events
```

## Connect Harbor

Under **Project → Webhooks**, add an HTTP endpoint. Use the **Default**
JSON payload format, select the desired events and keep certificate
verification enabled. For the example namespace use
`https://harbor-events.harbor.svc/events` and set **Auth Header** to the
literal string `Bearer ` followed by the value of `HARBOR_WEBHOOK_TOKEN`.
Use the same value in the bridge without the prefix. Keep this token
separate from the outgoing credentials.

Push a disposable artifact to a test project selected by your filters.
Check the webhook task in Harbor, the downstream destination and the
authenticated queue status. No test message is generated on startup.

| Endpoint | Behavior |
| --- | --- |
| `POST /events` | Requires bearer authorization and `application/json`. Returns 202 after the disk commit or 204 when all destinations filter out the event. |
| `GET /status` | Requires the same authorization. Returns `queued_bytes` and `limit_bytes` without payloads. |
| `GET /healthz` | Returns 204 when the HTTP listener is up. It does not contact remote destinations. |

The bridge accepts [Harbor Default events](https://github.com/goharbor/harbor/blob/v2.16.0/src/pkg/notifier/formats/default.go)
up to 900 KiB with `type` and a positive Unix-seconds `occur_at`.
CloudEvents envelopes and oversized requests are rejected. Check broker
and proxy message size limits before enabling large scan reports.

## Route events

The JSON configuration accepts 1–32 destinations with distinct, stable
names. Each optional filter is an exact, case-sensitive allowlist. A
destination must pass all its configured filters. Omitted or empty lists
accept all values. Events without repository metadata skip a destination
with an active project or repository filter.

| Filter | Harbor field | Example |
| --- | --- | --- |
| `types` | `type` | `["PUSH_ARTIFACT","DELETE_ARTIFACT","SCANNING_COMPLETED"]` |
| `projects` | `event_data.repository.namespace` | `["library"]` |
| `repositories` | `event_data.repository.repo_full_name` | `["library/worker"]` |

Harbor's configured event types apply first. Treat the ConfigMap as trusted
configuration. It controls endpoint addresses and which environment
variables are read. Use one bridge per trust boundary.

### HTTPS webhooks and SIEM

All HTTP destinations require HTTPS, use system trust roots and reject
redirects. `header_env` maps header names to environment variable names.
For example, `{"Authorization":"OUTBOUND_AUTHORIZATION"}` reads the entire
authorization value, including its scheme, from that variable.

* **webhook** sends the original body via POST with `Idempotency-Key`.
  Setting `hmac_env` reads the signing key from the named variable. Verify
  `X-Harbor-Signature` against `sha256=` followed by the lowercase hex
  HMAC-SHA256 of the exact request body. Use a constant-time comparison and
  keep a record of seen IDs if replay prevention is required.
* **splunk** sends JSON to
  [Splunk HTTP Event Collector](https://help.splunk.com/en/splunk-enterprise/get-data-in/get-started-with-getting-data-in/10.0/get-data-with-http-event-collector/format-events-for-http-event-collector)
  at `/services/collector/event`. Set `HEC_AUTHORIZATION` to `Splunk ` plus the
  HEC token. The envelope uses Harbor's event time and the sourcetype
  `harbor:webhook`. Success requires HTTP 2xx and HEC code 0. Use a token
  with indexer acknowledgment disabled. The bridge checks collector
  acceptance only. Other SIEM receivers accepting raw JSON can use
  `webhook`.

### OpenSearch and Elasticsearch

Set `kind` to `opensearch` or `elasticsearch`. Set `url` to the HTTPS base URL
and `index` to a dedicated event index. Create the indices and mappings
beforehand and grant only the necessary write permissions. Use an
authorization header supported by the cluster. The bridge PUTs each event
to `/<index>/_doc/<event-id>`. Identical payloads share a document.

Set `artifact_index` to a **separate** index to maintain a view of known
artifacts. Subscribe to **both** push and delete events. Documents use the
repository and digest as their identity and include project, repository,
digest, last reported tag, event ID, time and a deletion flag. Query
`deleted:false` for the active view. Keep tombstones to prevent stale
deliveries from restoring deleted artifacts.

The projection uses external versions supported by
[OpenSearch](https://docs.opensearch.org/latest/api-reference/document-apis/index-document/)
and [Elasticsearch](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-index).
Versions are twice the event timestamp with one added for deletes. A
same-second delete wins. Keep this bridge as the sole writer. The view
starts with events seen after activation, omits resources lacking a
repository or digest, and shows only the last reported tag. It cannot
reconstruct historic inventory, missed events or complete tag lists.

### Brokers

* **kafka** publishes the unmodified JSON to `kafka_topic` using TLS and
  all in-sync replica acknowledgments. Supply `kafka_brokers` as
  `host:port` entries. Set both SCRAM-SHA-512 credential variable names
  from the example for an authenticated broker. The Kafka key is the event ID.
* **sqs** uses the AWS SDK's default credentials and the region from a
  regional `sqs_queue_url`. Grant `sqs:SendMessage` on that queue. For a
  FIFO queue use a `.fifo` URL and supply `sqs_group_id`. The ID is sent as
  the `event_id` message attribute and as the FIFO deduplication ID.
* **pubsub** publishes to `projects/PROJECT/topics/TOPIC` with Google
  Application Default Credentials. Grant the publisher role on that topic.
  The `event_id` attribute accompanies the original JSON bytes.

Configure your platform's workload identity or mount the appropriate
credential file for cloud destinations. The sample Pod has no cloud
identity configured. For internal CA roots, mount a combined CA bundle
and set `SSL_CERT_FILE` to its path.

## Delivery and recovery

* Delivery is **at least once**. An event ID is the SHA-256 hex digest of
  the exact incoming JSON bytes. Harbor retries, or a crash between a remote
  acknowledgment and the local commit, can cause duplicates. Consumers
  should tolerate them. Retries can reorder events, including submissions
  to a FIFO queue.
* One bbolt transaction stores all matching copies. Workers retry failed
  copies independently with exponential backoff from one second to five
  minutes. Each send gets a 20-second deadline. Permanent failures stay
  queued. Check logs for the destination and event ID, repair credentials
  or receiver settings and allow the queue to drain.
* Monitor queued bytes, failed deliveries and actual free disk space.
  `queue_mib` defaults to 256 MiB across all copies. The cap includes keys
  and retry counters. Database pages, fragmentation and filesystem usage
  require additional space. The file reuses pages as deliveries finish.
  An exhausted or unwritable queue returns HTTP 503, so review failed
  webhook executions in Harbor if its retry window elapses.
* Use one replica and preserve its volume. Restart after rotating certificates,
  credentials or config. Before removing, renaming or repointing a destination,
  pause the corresponding Harbor webhook and wait for `queued_bytes` to reach
  zero. Pending items retain their destination **name**. Startup refuses to
  remove a destination with pending work.
* To roll back, stop new webhook deliveries, drain the queue and restore
  the previous image and configuration. Keep the PVC until you have verified
  all accepted events. Protect the volume and backups as potentially sensitive
  registry data.
