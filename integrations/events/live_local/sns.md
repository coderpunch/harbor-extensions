# Test Amazon SNS delivery locally

This optional test starts one [Moto](https://github.com/getmoto/moto)
server for SNS and SQS on a dynamically assigned IPv4 loopback port. The
launcher builds the Go tests from the local module cache and uses a fresh
temporary directory. The server and tests receive only fixture credentials.
The test transport checks the SDK's requested regional hostname and signing
header and then sends the message to the local port.

## Prepare

Use a disposable Linux development environment, Python 3.12 with venv and
Go 1.26 or newer. From `integrations/events`, cache the pinned Go modules
and install the emulator in a separate virtual environment. This step
requires package download access.

```sh
go mod download
envdir="$(mktemp -d)"
python3 -m venv "$envdir"
"$envdir/bin/python" -m pip install --only-binary=:all: 'moto[server]==5.1.20'
```

## Run

Disconnect the test machine from external networks if desired. Keep
loopback available and use the same shell and source directory.

```sh
"$envdir/bin/python" -I -B live_local/sns.py
```

Expect an initial HTTP 404 and a retry log for each topic. The test first
sends an authenticated Harbor webhook while the target topic is missing.
It checks that the event stays on disk, creates the topic and an SQS
subscription with raw message delivery, then advances the delivery clock
to retry. The local queue must drain and the subscriber must receive the
original JSON and event ID. The FIFO case also checks the group and
deduplication IDs.

The `TestLocalSNS/independent-audit-subscribers` case exercises the
[independent delivery example](../independent.example.json) with a journaled
administrative record. One consumer receives the event while a separate
queue remains unread. The second consumer then checks for the same event
and ID after the bridge has drained.

All three `TestLocalSNS` cases must pass. Moto's
in-memory state and the test binary disappear on shutdown. Discard the
virtual environment after testing. Live AWS authentication, IAM policy,
KMS, regional availability and service quotas remain unverified.

## Include the Core audit exporter

This optional path executes Core’s `TestAsyncAudit` child process from the
same revision. Use a trusted binary you build locally. During preparation,
set `core_src` to the absolute path to the patched Harbor `harbor/src`
directory after applying the overlay as shown in the
[Core Dockerfile](../../../Dockerfile). From `integrations/events`, keep
the Python environment from the preceding steps and build the fixture.

```sh
(
  cd "${core_src:?set the prepared Harbor src directory}" || exit 1
  CGO_ENABLED=0 go test -c -mod=readonly -tags=include_oss,include_gcs \
    -o "$envdir/cpaudit.test" ./pkg/cpaudit
)
```

Run the bridge tests and both audit cases on loopback.

```sh
"$envdir/bin/python" -I -B live_local/sns.py --audit-test "$envdir/cpaudit.test"
```

The Core test generates a synthetic pull through its asynchronous audit
notifier. A TLS endpoint connected to a one-byte bridge queue must return
503. Core retries with the identical OTLP payload against a queue with room
and receives 200. The same payload submitted with the webhook credential
must receive 401. The missing-topic and subscriber checks then run on the
queued audit event.

Expect both `TestLocalAuditSNS/default` and
`TestLocalAuditSNS/pseudonymized` to pass. The subscriber must receive the
operation, project, timestamps and outcome without the raw user, resource,
address or user agent. The second case enables `GDPR_AUDIT_LOGS` and checks
the operator checksum. The test uses temporary storage and disables the
Core audit database sink. It does not require a running Harbor deployment.
