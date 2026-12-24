# Enhanced auditing and OpenTelemetry export

Turn on one or more audit outputs by mounting a read-only JSON file in Core
and setting `HARBOR_AUDIT_EXPORT_CONFIG` to its absolute path. Start with
[example.json](example.json) and replace the endpoint or remove that setting.
For a local trial, `{"enrich_description":true}` works without a collector.
Invalid settings stop startup. Restart every Core replica after a change,
including credential rotation. To disable the extension, remove the environment
variable and restart. Existing database rows keep their descriptions.

## Configuration

| Key | Behavior |
| --- | --- |
| `enrich_description` | Append a JSON object containing `client_ip` and `user_agent` to Harbor's existing audit description. This also reaches any native syslog destination. |
| `json_stdout` | Write one JSON object per event to Core's standard output. Select records by the `harbor_event` property. |
| `otlp_endpoint` | Send [OTLP/HTTP](https://opentelemetry.io/docs/specs/otlp/#otlphttp) protobuf to a full HTTPS logs URL, typically ending in `/v1/logs`. The collector certificate must chain to a system trust root. Redirects are blocked. |
| `authorization_file` | Optional read-only Secret mount containing the complete Basic or Bearer authorization header value on one line. Requires an OTLP endpoint. |
| `events` | Array of exact Harbor event names. Omit or leave empty to select all enabled events. Upstream filtering still applies, including pull logging settings. |
| `trusted_proxies` | Optional canonical IP ranges in CIDR notation. Default to an empty array to record only the direct TCP peer. |

Restrict who can change the configuration. Protect the credential file and
allow outbound traffic only to the chosen collector. Use a SIEM with an OTLP
receiver, or route the events to it through an OpenTelemetry Collector.

Only trust proxies that append the actual peer address to `X-Forwarded-For`.
The extension walks from the immediate peer toward the client and stops at
the first untrusted address. Malformed chains fall back to the immediate peer.
Keep proxy ranges narrow. An untrusted workload inside a trusted range could
otherwise forge an origin. Background events may have no HTTP metadata.

## What the records contain

The two structured outputs carry event name and time, operator, project ID,
resource, outcome, client address and user agent. For OTLP, filter by
`service.name=harbor-core` and the event name. The user agent is client-supplied
and may be misleading. Structured exports exclude request URLs, bodies, raw
event payloads, HTTP authorization headers and operation descriptions. The
extension bounds client-supplied strings and redacts common credential forms.
Treat the remaining identifiers and client metadata as sensitive.

Harbor's database schema stays unchanged. If the description and client
metadata exceed 1,024 bytes, Core tries just the IP, then preserves the
original description. Export selection has no effect on which events Harbor
stores. A full queue or collector outage never suppresses native logging.

## Verification and delivery limits

Run a permitted pull on a test instance and check the `pull_artifact` event
in the selected outputs. Check the observed origin through each trusted
proxy. Repeat for an excluded event and verify it stays out of the extension
outputs. CI exercises the real notification and audit path with a temporary
TLS collector, an in-memory configuration and no external database.

Keep durable native audit storage enabled. Forwarding is best effort.
One worker drains a 1,024-event memory queue in batches of up to 64.
Each OTLP request has a five-second timeout. Delivery failures have no
automatic retry. Process shutdown can discard queued records. Core reports
dropped, unconfirmed and failed JSON counts to its log once per minute
when there are losses.
