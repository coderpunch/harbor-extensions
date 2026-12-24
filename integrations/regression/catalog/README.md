# Catalog growth regression

Measure the same private repository workload before and after populating a
Harbor catalog. Then push and pull larger images and check every repository,
tag, digest and OCI payload against the original input. The driver uses the
[registry fixture](../registry/README.md) with one Core process, Distribution
on local storage, PostgreSQL, Redis and a loopback HTTPS frontend. The only
inputs are local files and a named workload. There is no external target.

## Run

Prepare the [isolated regression environment](../README.md#run-the-same-scenarios)
on a disposable Ubuntu 24.04 host. With its directory in `trial`, choose one
command from the repository root. The runner creates new network and PID
namespaces and requires a new report path.

```bash
scripts/run-regression.sh "$trial" catalog
scripts/run-regression.sh "$trial" catalog-extended
```

The [weekly rehearsal](../../../.github/workflows/rehearsal.yml) runs the first
profile using a signed release archive and saves `catalog.json` in the
`weekly-drills` artifact. The extended command is opt-in. Allow at least
4 GiB of scratch space and memory for the isolated services, temporary
database, OCI blobs and test clients. Run the profiles separately. The
[offline tests](test_catalog.py) need no running services.

```bash
/usr/bin/python3 -I -B integrations/regression/catalog/test_catalog.py
jq '{passed, core_sha256, verified, throughput_ratio,
     before: .phases.baseline.pull, after: .phases.expanded.pull,
     large: .phases.large}' "$trial/catalog.json"
```

## Workload

| Setting or result required | Weekly | Extended |
| --- | ---: | ---: |
| Private projects | 8 | 16 |
| Repositories per project | 32 | 64 |
| Repositories in total | 256 | 1,024 |
| Concurrent workers | 16 | 16 |
| Distinct 16 KiB images per repository | 4 | 8 |
| Extra large images, one in each probe repository | 16 | 16 |
| Payload per large image | 4 MiB | 8 MiB |
| Tagged artifacts created and verified | 1,040 | 8,208 |
| Complete image pulls across all phases | 1,568 | 8,736 |
| Total uncompressed file payload sent and received | 232 MiB | 648 MiB |
| Required access denials | 40 | 80 |
| Deadline after services start | 480 s | 1,500 s |
| Report file | `catalog.json` | `catalog-extended.json` |

1. Create a writer and reader robot in each project. Seed 16 repositories
   spanning all projects with fresh, random, single-layer OCI images.
   Each repository receives separate signed pull and push grants. Requests
   use one API session and one registry session per worker. TLS verification
   remains enabled and redirects are disabled.
2. Record the baseline with one worker per seeded repository. Each worker
   cycles through its tags for 16 pulls, alternating tag and digest lookup
   on successive passes. Each pass starts by listing and checking the
   repository's artifacts. Verify every manifest, config and layer.
3. Populate the remaining repositories and repeat the identical probe against
   the same original tags. A new set of worker sessions starts each phase.
   No service cache is flushed. The ratio compares expanded throughput with
   the baseline on this runner.
4. Upload one large image per original repository and pull it back through
   the reader account. Generation runs outside the timed phase.
5. Using the reader accounts, page through each project's repositories and
   every repository's artifacts in groups of eight. Require exact totals,
   ordered names, artifact counts, tags and digest mappings. Pull and verify
   every image again. For each project, check that a reader cannot enumerate
   a neighboring project's repositories or artifacts, read its image, or
   initiate its own uploads. Also require denial of cross-project uploads
   by the writer. These denials have to return the expected HTTP status.

## Performance gates

The [driver](check.py) rejects any unexpected response, payload mismatch,
access violation, missing or extra sample, deadline breach or exceeded
latency or throughput budget. A worker failure stops new work and the
fixture closes its services. The deadline applies to the workload including
provisioning and image generation. In-flight requests use a 15-second HTTP
timeout. Service startup and cleanup are separate from that deadline.

| Operation | Maximum p95 |
| --- | ---: |
| Grant request, repository page, artifact page or small pull | 3 s |
| Small push | 5 s |
| Large push | 10 s |
| Large pull | 8 s |

The minimum rate is five operations per second for each comparison probe,
one for the large image round trip phase and three for each other phase.
Each timed phase includes worker startup and synchronization. A complete
push or pull counts as one operation. Each grant and each checked catalog
page also count as one. The final verification includes the elapsed time
for denial checks but excludes them from the operation count.

The JSON stores each phase's elapsed time, rates, operation counts, nearest
rank p50, p95, p99 and maximum latency. With only 16 large image samples the
p95 and p99 both select the slowest sample. Payload throughput counts only
the original file bytes, excluding transport overhead, tar headers, manifest
and config. The report also records the tested Core binary's SHA-256.
Failures include the last stage and exception type. Credentials and API
responses stay out of the report.

Use the ratio to investigate changes on equivalent hosts. Absolute budgets
gate each phase independently. A fast run on one host does not establish a
production throughput guarantee. The loopback trial does not exercise
independent hosts, external object storage or a production load balancer.
