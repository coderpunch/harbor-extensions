# PostgreSQL integrations

Two independent, opt-in features use the [shared PostgreSQL DAO](010-pgx.patch).
Set environment variables on each participating process and restart it.
With both features unset Harbor retains its existing connection and migration paths.

## AWS RDS IAM

Use the [RDS IAM database authentication guide](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html)
to prepare a disposable RDS PostgreSQL database. Use a separate Harbor database
login with the `rds_iam` role and the required schema privileges. Grant the
workload's AWS identity `rds-db:connect` for that database resource ID and user.
Use an AWS SDK credential provider such as a Pod role. Mount the trusted RDS
CA bundle on every database client.

Set the following on the patched components, substituting the actual DB endpoint,
region, user and CA path. The database host, port, database name, SSL mode
and username are Harbor settings. Jobservice retrieves its database settings
from Core. The IAM switch, AWS identity and trust bundle are local to each process.

```sh
HARBOR_RDS_IAM=true
AWS_REGION=us-east-1
POSTGRESQL_HOST=example.abcdef.us-east-1.rds.amazonaws.com
POSTGRESQL_PORT=5432
POSTGRESQL_DATABASE=registry
POSTGRESQL_USERNAME=harbor_iam
POSTGRESQL_SSLMODE=verify-full
PGSSLROOTCERT=/etc/harbor/rds-ca.pem
```

Use the real RDS hostname. IAM mode requires a single DNS endpoint and
certificate and hostname verification. The [AWS SDK for Go v2](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.Connecting.Go.html)
signs a token for each new physical connection, including migration connections.
A failed credential lookup fails that connection. IAM ignores the configured
PostgreSQL password. The pool can reuse established connections after the
15-minute token expires.

Core and Jobservice must both use builds containing this patch for a shared
IAM-only database user. Check any additional direct clients, including the
standalone migrator and exporter. Provide a patched build or a separately
configured login for each. An existing password client can lose access if its
user is switched to IAM.

Verify on a disposable database by initializing the schema, running a job,
then opening fresh connections after 15 minutes. Test denial with a
non-authorized identity. For rollback, restore a working password login and
its secret, unset `HARBOR_RDS_IAM` on every IAM client and restart.

## PGX pool metrics

Harbor pools pgx connections through Go's `database/sql`. Enable the exporter
with an HTTPS OTLP/HTTP endpoint including its metrics path. Set a distinct
service name on each component. The interval and mounted bearer token file
are optional.

```sh
HARBOR_PGX_METRICS_URL=https://collector.example.org:4318/v1/metrics
HARBOR_PGX_METRICS_INTERVAL=30s
HARBOR_PGX_METRICS_BEARER_FILE=/run/secrets/collector-token
OTEL_SERVICE_NAME=harbor-core
```

The binary protobuf exporter samples each ORM pool independently. It includes
service name, host instance and pool alias. It sends no SQL, DSNs or database
credentials. The exporter reloads the token for each sample, refuses redirects
and times out after five seconds. Failed samples produce a warning. The next
interval sends a new snapshot. Intervals range from one second to one hour
and default to 30 seconds.

All metrics have the prefix `harbor.pgx.pool.`.

| Metric suffix | Meaning |
| --- | --- |
| `limit`, `open`, `in_use`, `idle` | Connection gauges. A zero limit means unlimited. |
| `wait_count`, `wait_duration` | Cumulative waits and total nanoseconds waiting. |
| `closed_max_idle`, `closed_idle_timeout`, `closed_lifetime` | Cumulative closes for each pool limit. |

Verify that the collector receives all nine metrics while exercising the API
and a background job. Unset the metrics URL and restart to stop exporting.

## Test coverage

[Automated tests](../../overlay/pkg/cpdatabase) exercise offline SDK signing
with dummy credentials, rotation, invalid configuration and a disposable TLS
collector with real OTLP requests and responses. They do not exercise a live
AWS account or production PostgreSQL server.
