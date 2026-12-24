# Multi-replica Harbor rehearsal

The [weekly workflow](../../../.github/workflows/rehearsal.yml) starts multiple
copies of the signed release's Linux amd64 Core binary in one disposable
network namespace. A local TLS endpoint distributes requests between the
processes. They have separate working directories, listeners and memory.
They share PostgreSQL, Redis, Distribution, token signing keys and a loopback
endpoint, as replicas of one registry would.

## Run locally

Use the [regression runner setup](../README.md#run-the-same-scenarios) on
a disposable Linux machine. With a fresh prepared directory in `trial`, run
the following commands from the repository root.

```bash
scripts/run-regression.sh "$trial" cluster
jq '{passed, stage, completed, replica_ratio, failover}' "$trial/cluster.json"
python3 -I -B integrations/regression/cluster/test_cluster.py
```

The runner drops privileges and starts a network namespace with loopback
only. The [driver](check.py) accepts paths to Core, its SQL migrations and a
new JSON report. It generates temporary credentials, a local TLS certificate and data.
There is no external target option. The deliberate process termination below
only affects a child started by this exercise.

## What must pass

The [load generator](../scale/README.md) verifies a private OCI manifest,
config and layer on each pull. Each project gets a read-only robot and a
writer. They use separate sessions and receive scoped grants. Each writer
publishes 14 unique images with 128 KiB payloads. Its paired reader pulls
by tag and digest while new versions are written.

| Phase | Core processes | Concurrent clients | Private projects | Pushes | Pulls |
| --- | ---: | ---: | ---: | ---: | ---: |
| Light | 1 | 2 | 1 | 14 | 28 |
| Baseline | 1 | 16 | 8 | 112 | 224 |
| Dual | 2 | 16 | 8 | 112 | 224 |
| Survivor | 1 | 16 | 8 | 112 | 224 |
| Rejoined | 2 | 16 | 8 | 112 | 224 |

The timed phases total 462 pushes and 924 pulls. Provisioning, permission
probes, extra reads and the interrupted upload are excluded from
timed operations. Each timed phase must finish in 120 seconds. Push and pull
p95 limits are 3,000 ms and 2,500 ms, respectively. The minimum rate is
two completed operations per second in the light phase and four in the
other phases. The test checks the exact number of upstream connections and
round-robin balance. Each timed push uses five requests and each pull three.

Before splitting traffic, the test routes a grant issued by each Core to
the other replica and verifies access to the matching private image.
Every multi-project phase checks denied cross-project reads and writes and
rejects attempts to upload using the read-only grant.

The fault test stops the second Core immediately after it returns HTTP 202
for a new upload. The [dispatcher](dispatch.py) tries that stale endpoint
first. After one refused connection it routes the pending PUT to the surviving
Core. The dispatcher never replays a request after connecting. The survivor
must finish the original upload and serve the matching bytes within
30 seconds. A new replica then reads the same tag with a pre-failure grant
before sharing traffic again.

## Interpreting the report

Download `cluster.json` from the `weekly-drills` artifact. Check `passed`,
`stage` and the Core SHA-256 first. Each completed phase includes transfer
counts, timings, throughput and an ordered list of backend connection counts.
The `load_ratio` compares the baseline rate to the light rate.
The `replica_ratio` compares the dual rate to the baseline rate with identical
client concurrency. A ratio near one indicates similar measured throughput.
Both ratios are observations. The thresholds above gate the run.

This exercise covers failure of a Core process on one host. The dispatcher,
database, Redis and storage remain available throughout. The shared CPU,
local file system and single TLS endpoint can limit throughput. Capacity and
physical node loss still require a separate deployment with independent
workers, representative storage, catalog size and network latency. Measure
normal and degraded service against those deployment objectives before
assigning a production capacity or recovery target.
