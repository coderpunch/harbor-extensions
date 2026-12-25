# Harbor event bridge

Run this optional service beside Harbor. Route authenticated Harbor webhooks
and, optionally, [Core audit records](#forward-core-audit-events) to one
or more destinations. Each destination has its own filters, worker and
persistent retry queue. Only the bridge needs downstream credentials.

**Upgrading from cp.14 or earlier?** [Drain the old queue first](#upgrade-and-rollback).
Those releases cannot establish which receiver owns pending records.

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
server. It runs separately using verified release packages on disk. The
[SNS integration test](live_local/sns.md) exercises standard and FIFO delivery
through a local Moto emulator. It can also run the Core audit notifier
through the bridge with both standard and pseudonymized logging.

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
| `GET /status` | Requires webhook authorization. Returns aggregate `queued_bytes` and `limit_bytes` across both sources. |
| `GET /status/webhook` | Requires webhook authorization. Returns [counters](#capacity-and-monitoring) keyed by webhook destination name. |
| `GET /status/audit` | Requires audit authorization. Returns counters keyed by audit destination name. Available only with audit enabled. |
| `GET /healthz` | Returns 204 when the HTTP listener is up. It does not contact remote destinations. |

The webhook path accepts [Harbor Default events](https://github.com/goharbor/harbor/blob/v2.16.0/src/pkg/notifier/formats/default.go)
up to 900 KiB with `type` and a positive Unix-seconds `occur_at`.
CloudEvents envelopes and oversized requests are rejected. Check broker
and proxy message size limits before enabling large scan reports.

## Forward Core audit events

The audit endpoint is disabled by default. Use this feature with the matching
[Core audit exporter](../../features/audit/README.md). Keep native audit
storage enabled. Forwarded events are a restricted view of Harbor audit
records.

1. Reserve a **dedicated** topic or other destination for audit events. Never
   combine raw webhooks and audit output on the same receiver, since a
   webhook sender controls its JSON. The bridge refuses to share the same
   SNS ARN across the two sources. Separate deployments and volumes provide
   independent capacity and trust boundaries.
2. Add a destination like the one below. Set a random, independent
   `HARBOR_AUDIT_TOKEN` of at least 32 printable ASCII characters without
   spaces in the bridge environment. Keep `HARBOR_WEBHOOK_TOKEN` separate.
   It still authorizes webhooks and status requests. Do not reuse either
   credential for outgoing requests.
3. Allow the Core replicas to reach the service over HTTPS. Direct HTTP
   listeners with audit enabled must bind to a loopback IP behind a trusted
   local TLS proxy. Limit access to the audit path to Core. The bearer
   credential authenticates the sender. OTLP resource labels alone convey
   no authority.
4. Mount a private, read-only file on each Core replica with one line,
   `Bearer ` followed by the audit token. Configure the Core exporter
   as shown below. Review the topic subscriptions and filters, restart the
   bridge, then restart the Core replicas. Run a permitted pull in a selected
   project and check the native log, the subscriber and the queue status.

This example goes in the bridge's `destinations` list.

```json
{
  "name": "audit-sns",
  "kind": "sns",
  "source": "audit",
  "sns_topic_arn": "arn:aws:sns:us-east-1:123456789012:harbor-audit",
  "types": ["pull_artifact", "delete_artifact"],
  "project_ids": [7]
}
```

Mount this separate example as Core's `HARBOR_AUDIT_EXPORT_CONFIG` file.

```json
{
  "otlp_endpoint": "https://harbor-events.harbor.svc/v1/logs",
  "authorization_file": "/run/secrets/harbor-audit-authorization",
  "pseudonymize": true,
  "events": ["pull_artifact", "delete_artifact"]
}
```

The bridge accepts uncompressed [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/#otlphttp)
protobuf on `POST /v1/logs`. It expects a single `harbor-core` resource and
`coderpunch.harbor.audit` scope with 1–64 records in at most 512 KiB.
The optional `types` filter matches the [approved audit event names](audit.go).
The optional `project_ids` filter accepts positive numeric IDs. Omit it
to receive global events. Webhook-only `projects`, `repositories` and
`artifact_index` settings cannot be used for audit destinations.

Each matching record becomes a JSON message containing `source` (audit),
`type`, `project_id`, `successful`, `occur_at` (Unix seconds) and two decimal
strings for the event and observation times in nanoseconds,
`time_unix_nano` and `observed_time_unix_nano`. If Core supplies a pseudonymous
user checksum, the message includes `user_hash`. Treat the checksum as
sensitive since predictable usernames can be matched. The bridge excludes
raw usernames, resource names, client addresses, user agents, message bodies
and unrecognized fields before queueing or forwarding.

A 200 protobuf response confirms the bridge committed all selected copies
together. This includes batches where filters skipped every record.
Verify final delivery independently. A malformed batch returns 400 without
committing any records.
The bridge returns 429 when busy or 503 when the queue cannot accept the
batch. Core's default exporter has a bounded retry window. Monitor
`audit_log_otlp_dropped_total` in that mode.

### Durable Core audit stream

Upgrade every bridge before enabling `durable_otlp` and pseudonymization in
[Core](../../features/audit/README.md). Older bridges can omit sequence
information or reject administrative records. For reconciliation, reserve an
audit destination without `types` or `project_ids` filters. Review Core's
event selection too. The example above intentionally selects only two events
in one project and would exclude administrative changes.

Journaled records add `stream_id` (32 lowercase hex characters), `sequence`
and `source_id` (positive decimal strings). The source ID identifies a native
audit row or administrative revision. Committed `update_feature` and
`update_organization` records have `project_id` zero, `action` and a
`scope_hash`. Protect these hashes like `user_hash`.

At the unfiltered receiver, deduplicate by `(stream_id, sequence)`. Compare
numeric sequences against Core's journal after delivery retries have drained.
Retries can produce duplicates and out-of-order messages. Investigate missing
sequences against the journal, filters and bridge counters before replay.

To disable the route, stop sending from Core, let the queue drain, remove
all audit destinations and restart the bridge. Pending work blocks a switch
between source types under the same destination name.

## Route events

The JSON configuration accepts 1–32 destinations with distinct, stable
names. The default source is `webhook`. Each optional filter is an exact,
case-sensitive allowlist. A destination must pass all its configured
filters. Omitted or empty lists accept all values. Events without repository metadata skip a destination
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
  `harbor:webhook` or `harbor:audit` from the authenticated route, ignoring
  any source claim in the event body. Update saved searches that relied on
  the old single sourcetype. In a test index, verify a known webhook and
  audit event under their respective sourcetypes before switching searches.
  Success requires HTTP 2xx and HEC code 0. Use a token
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
  regional `sqs_queue_url`. The sender ignores configured SDK endpoint overrides
  and refuses redirects. Grant `sqs:SendMessage` on that queue. For a
  FIFO queue use a `.fifo` URL and supply `sqs_group_id`. The ID is sent as
  the `event_id` message attribute and as the FIFO deduplication ID.
* **sns** publishes the original Harbor JSON to an existing Amazon SNS topic.
  Set `sns_topic_arn` as shown in the [example](config.example.json). See
  [Amazon SNS topics](#amazon-sns-topics) for permissions and size limits.
* **pubsub** publishes to `projects/PROJECT/topics/TOPIC` with Google
  Application Default Credentials. Grant the publisher role on that topic.
  The `event_id` attribute accompanies the original JSON bytes.

Configure your platform's workload identity or mount the appropriate
credential file for cloud destinations. The sample Pod has no cloud
identity configured. For internal CA roots, mount a combined CA bundle
and set `SSL_CERT_FILE` to its path.

### Amazon SNS topics

Grant the bridge's AWS identity `sns:Publish` on one reviewed topic ARN
per destination. Check who can subscribe before routing sensitive events.
For example, this destination publishes artifact pushes to a FIFO topic.

```json
{
  "name": "notifications",
  "kind": "sns",
  "types": ["PUSH_ARTIFACT"],
  "sns_topic_arn": "arn:aws:sns:us-east-1:123456789012:artifacts.fifo",
  "sns_group_id": "harbor"
}
```

Remove `sns_group_id` for a standard topic. The bridge uses AWS SDK default
credentials and derives the signing region from the ARN. It accepts the
`aws`, `aws-cn` and `aws-us-gov` partitions. It sends a signed
[Publish request](https://docs.aws.amazon.com/sns/latest/api/API_Publish.html)
over HTTPS to the SDK's regional SNS endpoint. The publisher ignores custom
endpoint URL overrides and refuses redirects. Mobile endpoints and direct
SMS targets are unsupported. Use a trusted runtime and AWS profile for
credential discovery.

Subscribers receive the unmodified JSON as the SNS message and a string
attribute named `event_id`. For FIFO topics the bridge also sends this ID
as the deduplication ID. Set raw delivery on an SQS subscription to receive
the JSON directly as its message body. A successful bridge delivery means
SNS acknowledged publication with a message ID. Monitor subscription
failures separately.

The bridge assumes the [topic size limit](https://docs.aws.amazon.com/sns/latest/api/API_CreateTopic.html)
is 262,144 bytes. If the topic uses a custom `MaximumMessageSize`, set
`sns_max_message_bytes` to that value (1,024–1,048,576) on this destination.
Changing this setting leaves the AWS topic unchanged. The bridge reserves
78 bytes for the [event ID attribute](https://docs.aws.amazon.com/sns/latest/dg/sns-message-attributes.html).
The original 900 KiB ingress limit still applies. Events matching an SNS
destination must be UTF-8. Invalid encoding returns 400. An event exceeding
a matching topic limit returns 413. Both errors reject the entire event
before writing any copies. Use filters or separate bridges for large reports.

## Delivery and recovery

* Delivery of accepted copies uses **at-least-once** semantics.
  An event ID is the SHA-256 hex digest of
  the outgoing event JSON bytes before destination-specific wrapping. For
  webhooks this is the original body. Retries or a crash between a remote
  acknowledgment and the local commit can cause duplicates. Consumers
  should tolerate them. Retries can reorder events, including submissions
  to a FIFO queue or topic.
* One bbolt transaction stores all matching copies. Workers retry failed
  copies independently with exponential backoff from one second to five
  minutes. Each send gets a 20-second deadline. Permanent failures stay
  queued. Check logs for the destination and event ID, repair credentials
  or receiver settings and allow the queue to drain.

### Capacity and monitoring

The top-level `queue_mib` defaults to 256 MiB and supports up to 65,536 MiB.
Use `queue_mib` inside a destination to reserve a positive whole number of
MiB. Destinations with zero or omitted limits split the remainder equally,
rounded down to bytes. For example, an 8 MiB reservation in a 12 MiB queue
leaves 2 MiB each for two other destinations. Oversubscription and empty
shares fail startup. Minimum reservations are 900 KiB plus 17 bytes per
webhook destination and 64 KiB per audit destination. Unallocated bytes
remain unused. A destination cannot borrow another's share.

Allow for the largest expected request per destination, including a full
OTLP batch and 17 bytes per copy for its key and retry counter. If any
matching destination lacks space, the entire request returns 503 with no
copies enqueued. Even records with disjoint filters in the same OTLP batch
wait together. Core's durable cursor retries that batch before advancing.
For an audit stream that must stay available when secondary subscribers
fail, use one reliable broker destination with independent subscribers.
Requests targeting only other destinations can still proceed.
Disk errors and process outages affect all queues. Allow additional space
for database pages and fragmentation. Monitor free space on the volume.

The [independent delivery example](independent.example.json) reserves
192 MiB for a single unfiltered audit topic and 64 MiB for a signed webhook.
Give each audit consumer a dedicated SQS queue subscribed to that topic with
raw delivery. Grant publication only from the bridge and restrict each queue
to its topic and intended consumer. Configure queue retention, dead-letter
handling and alerts for undelivered messages. A paused consumer can catch up
within its queue's retention period while the others keep receiving events.
The topic remains a shared dependency for audit delivery.

Check `/status/webhook` and `/status/audit` with their own tokens. Each
destination reports these persisted counts and its current reservation.

| Field | Meaning |
| --- | --- |
| `limit_bytes`, `queued_bytes`, `queued_records` | Destination capacity and current usage |
| `accepted_total` | All committed copies, equal to delivered plus queued records |
| `delivered_total` | Receiver acknowledgments committed locally |
| `failed_attempts_total` | Failed sends rescheduled for retry |
| `capacity_rejections_total` | Requests this destination lacked room for, including repeated attempts |

Alert on rising failures, rejections or sustained backlog. A rejection can
be retried. Inspect sender-side drops and failed Harbor webhook executions
to identify lost input. Compare deliveries with subscriber receipts.

### Changing a destination

Each queue stores a versioned SHA-256 fingerprint of its configuration,
including destination name, input source, receiver, filters and credential
variable names. The fingerprint excludes queue sizes and secret values.
Selector order and duplicates do not matter. Protect DNS, routing, identity
and secret configuration separately. Changing those can affect who receives
data even when a URL stays the same.

Pause the affected senders and drain the route before renaming, removing,
repointing or changing filters. Pending data blocks such changes at startup.
To recover, restore the original configuration and restart. Rebinding a
drained destination resets its counters. Restart after rotating credentials
under the same variable names or changing reservations. Both preserve
counters. Check all resulting shares, since adding a destination can
shrink existing ones. The bridge refuses any share below current usage.

### Upgrade and rollback

1. Use a single replica. Pause webhook and audit submissions and wait for
   `/status` to report zero queued bytes. Verify delivery at the receivers.
   Stop the process and back up the volume and matching configuration.
   Keep a verified copy of the original image. Protect these backups as
   sensitive registry data.
2. Start the new image against the drained database. It upgrades empty
   pre-binding queues in one transaction. If any legacy messages remain,
   startup fails without migrating them. Restart the **original** image
   with its **original** configuration, repair delivery and drain first.
   Never send an unbound backlog to a replacement receiver or delete it to
   bypass the check.
3. Check reservations, send one selected event from each source and verify
   receiver contents and counts before resuming normal submissions.
4. For rollback to a pre-binding image, first follow the [Core audit guide](../../features/audit/README.md)
   for any enabled audit journal. Older bridges cannot handle that stream.
   Pause, drain, verify and back up again. Preserve the upgraded database
   separately. Start the previous image with a **fresh database path** and
   its original configuration without per-destination `queue_mib`.
   Older images cannot open the upgraded queue.
