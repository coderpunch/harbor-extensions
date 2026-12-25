# Durable OTLP audit delivery

Use this mode when a collector outage or Core restart must preserve pending
records. It changes PostgreSQL and adds write latency. Test on a disposable
instance, size storage and back up the database before enabling it.

## Enable capture

Use the same [Core settings file](README.md) on every replica. Stop writers
during initial installation and avoid mixing old and new exporters.

```json
{
  "durable_otlp": true,
  "pseudonymize": true,
  "otlp_endpoint": "https://events.example.org/v1/logs",
  "authorization_file": "/run/secrets/otlp-header"
}
```

Keep Harbor's effective `skip_audit_log_database` setting false. Core checks
this at startup. Verify the stored setting even if the environment already
sets `SKIP_LOG_AUDIT_DATABASE=false`. Core needs privileges to install tables,
a function and triggers in `public`. Source writers need journal write access.
Configure an authenticated OTLP/HTTP protobuf endpoint. One database stream
binds to one URL and sorted event set. Changing either requires a planned
stream retirement. Credentials can rotate without changing the stream.

* Capture starts when the triggers commit. Each selected insert in
  `audit_log_ext`, `cp_feature_changes_v1` or `cp_org_changes_v1` commits
  with its journal entry. Core installs triggers on the optional histories
  present at initialization. Check all expected triggers after upgrades.
  A storage failure can abort the source write. Concurrent selected writes
  serialize briefly on a single allocator row.
* With an explicit `events` list, include `update_feature` and
  `update_organization` for administrative changes. These carry the revision
  as `harbor.audit.source_id`, project 0, success, `harbor.audit.action` and
  `harbor.audit.scope_hash`. For native events the source ID is the audit row
  ID. Actor and affected object names become linkable SHA-256 checksums.
  Keep journals and receipts private. No configuration snapshots, client
  addresses or user agents enter this export.
* Only committed inserts in those sources are covered. There is no backfill
  or record of failed administrative attempts. Upstream filtering, missing
  native events and direct SAML callbacks without a native login record
  remain outside this guarantee. JSON stdout remains best effort.

## Delivery and monitoring

Deduplicate by `(harbor.audit.stream_id, harbor.audit.sequence)`. Each stream
has a random identifier and contiguous sequence beginning at 1. Observation
times persist through replay. One sender across Core replicas locks a separate
cursor for each attempt of up to 64 records. A five-second request timeout,
disconnection or HTTP 429, 502, 503 or 504 triggers continued retries with
backoff. Loss of an acknowledgement can replay accepted entries. A valid
HTTP 200 protobuf acknowledgement with zero rejections advances the cursor.
A permanent failure, untrusted certificate, unexpected response type or
partial rejection blocks the batch. A missing pending entry also stops delivery.

```sql
SELECT stream_id, tail, ack, tail-ack AS pending, blocked, failures, retry_at
FROM public.cp_audit_stream_v1 JOIN public.cp_audit_cursor_v1 USING(singleton);
```

Alert on `audit_log_otlp_blocked`, `audit_log_otlp_gap`, increases in
`audit_log_otlp_storage_errors_total` and sustained growth of
`audit_log_otlp_queue_length`. Use the maximum across replicas for shared
gauges. The backlog includes unacknowledged in-flight records. Check the
database directly if replicas are unavailable. Monitor free space and
journal growth. Retention is indefinite by default. Archive and verify
acknowledged prefixes independently before any approved pruning. Keep all
pending entries and the range required for replay.

## Compare independent receipts

`audit_log_otlp_delivered_total` counts collector acknowledgements. A bridge
may accept filtered records or queue a later delivery. Maintain at least one
unfiltered Events audit webhook without type or project filters. Export its
stored JSON bodies independently, one per line for exactly one stream and
closed interval. Keep that export and the latest verified sequence outside
Harbor's backup domain. Compare against the same interval in PostgreSQL.

```sh
umask 077
psql -XwqAt -v ON_ERROR_STOP=1 -v first=1 -v last=5 \
  -f features/audit/expected.sql > expected.jsonl
python3 -I -B features/audit/reconcile.py --first 1 --last 5 expected.jsonl receipts.jsonl
```

Use at most 100,000 sequences and 500,000 receipts per check, 4 KiB per line.
The tool allows reordered and duplicate identical deliveries, reports
duplicates and fails on missing, changed, conflicting or out-of-range
records. Investigate any mismatch before advancing the independent checkpoint.
Keep original receipts for incident review.

## Resume a blocked batch or replay

Stop all senders and writers, preserve the journal and cursor, and obtain
operator approval. For `rejected` repair the collector or credentials first.
For `gap` recover the original missing records from a verified backup. Never
skip a missing entry. Check the full intended replay range against retained
evidence. In psql set `stream` and `ack` to the inspected values and `first`
to the first sequence to replay. To resume without rewinding use `ack + 1`.

```sql
UPDATE public.cp_audit_cursor_v1 d
SET ack=:'first'::bigint-1, blocked='', failures=0, retry_at=clock_timestamp()
FROM public.cp_audit_stream_v1 s
WHERE d.singleton AND s.singleton AND s.stream_id=:'stream'
  AND d.ack=:'ack'::bigint AND :'first'::bigint BETWEEN 1 AND d.ack+1
  AND (SELECT count(*) FROM public.cp_audit_journal_v1
       WHERE seq BETWEEN :'first'::bigint AND s.tail) = s.tail-:'first'::bigint+1
RETURNING d.ack;
```

Require one returned row. Restart senders, check the cursor drains, and
reconcile again before accepting the repair.

## Restore or retire a stream

**Fence every writer and sender before restore.** Keep the original and
restored sites isolated and block restored outbound traffic. Drain in-flight
requests and all independent bridge queues to the authoritative receiver.
Obtain the original stream ID and highest sequence from independent, complete
receipts. A restored database alone cannot detect reuse of an earlier sequence.

```sh
psql -XwqAt -v stream="$stream" -v high_water="$highest" -f features/audit/restore-check.sql
```

This read-only check requires the same identity, `ack ≤ highest ≤ tail`,
no blocked batch and a complete pending range. Also verify the historical
prefix and retained suffix against archived evidence and independent receipts.
Resume the original identity only after proving continuity and fencing any
other copy. Pending entries may be replayed. Record any lost history.

If the receiver is ahead of the snapshot, there is a fork, or continuity
is uncertain, keep writers offline. Seek a newer consistent backup or
**get explicit approval to retire the old stream**. Confirm the exact restored
`stream`, `tail` and `ack` and preserve a separate backup before running this
owner operation with schema creation privileges.

```sh
psql -XwqAt -v approval="archive:$stream:$tail:$ack" -f features/audit/archive-stream.sql
```

The transaction moves the three tables to `cp_audit_retired_<stream>`
and keeps source triggers in place. They block writes until a durable Core
installs a new random identity. Confirm the new ID before admitting traffic.
Reconcile old pending entries separately. They stay archived and do not
automatically enter the new stream. Document both IDs and any unresolved gaps.

Removing the environment variable stops sending but leaves capture active.
For permanent decommissioning, drain, reconcile and archive first. While
writers remain fenced, have the database owner remove only the
`cp_audit_capture_v1` triggers on the three installed sources, then restart
with durable mode disabled. Preserve archives under the agreed retention policy.

## Disposable tests

Run [durable.py](../../integrations/regression/audit/durable.py) with
`--core`, `--migrations` and `--long-outage` for outage and restart coverage.
[receipts.py](../../integrations/regression/audit/receipts.py) takes
`--core`, `--migrations` and `--events` and verifies a real local webhook
plus a separate PostgreSQL dump and restore. Use release-matched binaries.
