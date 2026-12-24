# Concurrent registry regression

Run a bounded mixed push and pull workload against a disposable Harbor Core,
Distribution, PostgreSQL and Redis. Each profile creates private projects with
separate reader and writer robots. Each worker owns its HTTPS session, verifies
the temporary certificate and sends requests only to the fixture's loopback
listener. There is no remote target option.

The [image workflow](../../../.github/workflows/image.yml) checks the packaged
candidate with the smoke profile. The [release rehearsal](../../../.github/workflows/rehearsal.yml)
runs the stress profile against a verified published Core archive. Compare
the Core SHA-256 in each result to confirm which binary was exercised.

## Run locally

Prepare the [regression environment](../README.md#run-the-same-scenarios) on
a disposable Ubuntu 24.04 VM. With the prepared directory in `trial`, run
either scenario from the repository root. Use a fresh output location for
each run. The runner starts its own network and PID namespaces.

```bash
scripts/run-regression.sh "$trial" scale
scripts/run-regression.sh "$trial" scale-stress
jq '{profile, passed, metrics, violations, throughput_ratio}' "$trial/scale-stress.json"
```

The [driver](check.py) accepts `--profile smoke` or `--profile stress` and the
usual local `--core` and `--migrations` paths. It prints the aggregate result
as its final stdout line. Pass `--report PATH` to save the JSON in a new file.
The [gate tests](test_scale.py) run without starting any services.

```bash
/usr/bin/python3 -I -B integrations/regression/scale/test_scale.py
```

## Workload and gates

| Metric | Smoke | Stress |
| --- | ---: | ---: |
| Private projects | 2 | 4 |
| Concurrent clients | 4 | 8 |
| Random payload per image | 64 KiB | 256 KiB |
| Rounds per project | 10 | 40 |
| Measured pushes | 20 | 160 |
| Measured pulls | 40 | 640 |
| Maximum push p95 | 1,500 ms | 3,000 ms |
| Maximum pull p95 | 1,000 ms | 2,500 ms |
| Minimum combined operations per second | 4 | 8 |
| Mixed traffic deadline | 75 s | 300 s |

Before the stress workload, a separate baseline project runs two workers
for 20 rounds with the same 256 KiB payload and four pulls per push. Its
100 operations have the same latency limits, a 90-second deadline and a
minimum throughput of four operations per second. Both phases must pass.
The table above covers the main workload of each profile.

1. Seed and read a unique single-layer OCI image in every project. Require
   denial of cross-project reads, cross-project writes and reader uploads.
2. Synchronize workers at each round. One writer per project uploads a new
   layer, config and manifest through Core under a unique tag. Each reader
   concurrently fetches the preceding round's image, alternating between tag
   and digest. Every operation checks the returned digests or actual bytes.
   The local HTTPS frontend has an accept queue of 32 so small synchronized
   bursts do not overrun Python's default backlog.
3. Check every project's final image and repeat the permission checks.
   Fail on incorrect bytes, an unexpected HTTP status, a worker error, a
   timeout, incomplete sample counts or any breached performance gate.
   A worker failure aborts the round barrier. The shared client uses a
   15-second request timeout. The mixed workload also checks its deadline
   before each request and limits the time spent waiting for other workers.

## Interpret the results

The JSON records the Core binary SHA-256, profile settings and pass status.
Successful workloads include counts, nearest-rank p50/p95/p99 and maximum
latencies for each operation, elapsed seconds and combined operations per
second. Each operation includes the complete image transfer, verification
and HTTP overhead. Aggregate throughput includes time waiting for the
slowest worker in each round. Payload MiB/s counts the original file size
once per completed operation. It excludes protocol overhead. Provisioning,
image generation, seed reads and final verification are outside the timed
interval. A failure before all samples are available records the stage and
exception class without exposing credentials or response bodies.

In the stress report, compare `metrics` with `baseline.metrics` on the same
runner. The `throughput_ratio` divides the eight-worker rate by the
two-worker rate. This observation helps identify contention. Each phase has
absolute regression thresholds so an unusually slow baseline cannot mask a
slow stress run. Smoke uses smaller images and a different read/write ratio.

Compare the same profile on equivalent runners. The budgets catch large regressions
in the packaged binary and fixture. Production capacity still depends on
the network, storage, identity and cluster topology. These trials exercise
a single registry on loopback with local storage and a temporary TLS proxy.
