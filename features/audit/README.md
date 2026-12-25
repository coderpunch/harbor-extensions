# Enhanced auditing and OpenTelemetry export

Turn on one or more audit outputs by mounting a read-only JSON file in Core
and setting `HARBOR_AUDIT_EXPORT_CONFIG` to its absolute path. Start with
[example.json](example.json) and replace the endpoint or remove that setting.
For a local trial, `{"enrich_description":true}` works without a collector.
Invalid settings stop startup. Restart every Core replica after a change,
including credential rotation. For the default in-memory mode, remove the
environment variable and restart to disable the extension. Existing database
rows keep their descriptions.

For recovery across outages and restarts, follow the [durable OTLP
guide](durable.md). It covers PostgreSQL changes, administrative revisions,
independent receipt checks, replay and safe retirement. **Fence writers before
restoring a database with durable auditing enabled.**

## Configuration

| Key | Behavior |
| --- | --- |
| `enrich_description` | Append a JSON object containing `client_ip` and `user_agent` to Harbor's existing audit description. This also reaches any native syslog destination. |
| `json_stdout` | Write one JSON object per event to Core's standard output. Select records by the `harbor_event` property. |
| `otlp_endpoint` | Send [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/#otlphttp) protobuf to a full HTTPS logs URL, typically ending in `/v1/logs`. The collector certificate must chain to a system trust root. Redirects are blocked. |
| `otlp_base_url` | Alternative to `otlp_endpoint`. Append `/v1/logs` to this HTTPS origin and optional path. Use one of the two settings. |
| `pseudonymize` | Publish a checksum in place of the username and omit peer metadata. Harbor's `GDPR_AUDIT_LOGS=true` always enables this. |
| `durable_otlp` | Opt into a PostgreSQL delivery journal. Requires OTLP, pseudonymization and database audit logging. |
| `authorization_file` | Optional read-only Secret mount containing the complete Basic or Bearer authorization header value on one line. Requires an OTLP endpoint. |
| `events` | Array of exact Harbor event names. Omit or leave empty to select all enabled events. Upstream filtering still applies, including pull logging settings. |
| `trusted_proxies` | Optional canonical IP ranges in CIDR notation. Default to an empty array to record only the direct TCP peer. |

For example, `"otlp_base_url":"https://logs.example.org/acme/otlp"`
posts to `https://logs.example.org/acme/otlp/v1/logs`. Use `otlp_endpoint`
for an exact URL, including collectors with a different path. Both options
reject URL credentials, query strings and fragments.

Restrict who can change the configuration. Protect the credential file and
allow outbound traffic only to the chosen collector. Use a SIEM with an OTLP
receiver, or route the events to it through an OpenTelemetry Collector.

Only trust proxies that append the actual peer address to `X-Forwarded-For`.
The extension walks from the immediate peer toward the client and stops at
the first untrusted address. Malformed chains fall back to the immediate peer.
Keep proxy ranges narrow. An untrusted workload inside a trusted range could
otherwise forge an origin. Background events may have no HTTP metadata.

## Default event fields

The two structured outputs carry event name and time, operator, project ID,
resource, outcome, client address and user agent. For OTLP, filter by
`service.name=harbor-core` and the event name. The user agent is client-supplied
and may be misleading. Structured exports exclude request URLs, bodies, raw
event payloads, HTTP authorization headers and operation descriptions. The
extension bounds client-supplied strings and redacts common credential forms.
Treat the remaining identifiers and client metadata as sensitive.

OTLP records expose `harbor.audit.operation`, `harbor.audit.resource.type`,
`harbor.audit.resource.name`, `harbor.audit.outcome` (`success` or `failure`)
and `harbor.project.id`. The previous `harbor.resource` and `harbor.success`
attributes remain available. The operator is in `user.name` when present.

To minimize identity data, enable `pseudonymize` or set Harbor's
`GDPR_AUDIT_LOGS=true` before starting Core. Both structured exports then
use a lowercase SHA-256 checksum of the operator name (`user.hash` in OTLP,
`user_hash` in JSON). The extension omits the IP address and user agent,
including from description enrichment. It redacts the resource for user
and membership actions and when the resource contains the operator name.
This does not rewrite Harbor's own audit fields or historical records.
Checksums are linkable, and other resource names can still identify people.
Restrict access to all sinks.

In default mode the database schema stays unchanged. If the description and client
metadata exceed 1,024 bytes, Core tries just the IP, then preserves the
original description. Export selection has no effect on which events Harbor
stores. A full queue or collector outage never suppresses native logging.

## Default delivery and overload

Keep durable native audit storage enabled. JSON and OTLP each have an
independent 1,024-record memory queue. If a queue fills, its newest arrival
is discarded. Neither worker waits for the other. A process exit can lose
pending records. Native storage still follows Harbor's configuration.

OTLP sends batches of up to 64 records. Each HTTP request has a five-second
timeout. The [OTLP/HTTP retry rules](https://opentelemetry.io/docs/specs/otlp/#retryable-response-codes)
apply to connection failures and HTTP 429, 502, 503 and 504. Each batch has
a two-minute delivery budget from its first attempt. Retries use exponential
backoff with jitter and honor `Retry-After` in seconds or as an HTTP date.
A requested delay beyond the remaining budget ends delivery. Certificate
verification failures, permanent responses and partial acknowledgements
do not trigger retries. Only a valid partial response's rejected record
count contributes to loss. An invalid acknowledgement counts the entire
batch as unconfirmed.

Retries reuse the original bytes and do not repeat the JSON, syslog or
database writes. A collector that accepts a batch and disconnects before
acknowledging it may receive duplicates. Forwarding is best effort.
Size the collector and its durable storage for the peak rate across all Core
replicas. Check native audit records when reconciling losses.

## Monitor default delivery

Scrape each replica's existing Harbor Core Prometheus endpoint over a
trusted network. These metrics appear when their output is configured.
There are no user, project or destination labels.

| Metric | Meaning |
| --- | --- |
| `audit_log_otlp_dropped_total` | Records lost on queue overflow, rejected by the collector or left unconfirmed after delivery ends. |
| `audit_log_otlp_delivered_total` | Records acknowledged by the collector. |
| `audit_log_otlp_retries_total` | Additional HTTP batch attempts. |
| `audit_log_otlp_queue_length` | Waiting records, excluding the batch in progress. |
| `audit_log_json_dropped_total` | Records lost to queue overflow or a failed JSON write. |

Alert on `sum(increase(audit_log_otlp_dropped_total[5m])) > 0`. Look for
sustained queue growth and retries before overflow. Counters reset at
process restart. An abrupt exit can discard queued records without updating
the counters. Core also logs aggregate losses once per minute when present.

## Verify the default configuration

Run a permitted pull on a test instance and check the `pull_artifact` event
in the selected outputs. Check the origin through each trusted proxy with
pseudonymization off. Repeat for an excluded event and verify it stays out
of the extension outputs. With pseudonymization enabled, confirm the
operator checksum and absence of the raw name and peer fields.

In a disposable environment, have your collector return 503 once, then
200. Check that the retry counter increments, the same payload reaches the
collector and the database contains a single row. A subsequent 400 should
increment the dropped counter without resending the batch. The Go tests
exercise this exporter, collector throttling, partial acknowledgements,
timeouts, a full queue and an isolated TLS collector. The
[Core regression](../../integrations/regression/audit/check.py)
checks database and JSON counts during a collector failure.
