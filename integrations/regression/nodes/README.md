# Multi-node registry rehearsal

The [weekly rehearsal](../../../.github/workflows/rehearsal.yml) boots the
verified Linux amd64 Core binary on two independent Ubuntu guests. Each VM
has a separate kernel, boot ID, temporary filesystem and network stack.
The guests share signing keys, PostgreSQL, Redis and Distribution. The
bootstrap Core stops before either VM receives a request.

## What the check proves

1. Create private projects and scoped robot accounts on A. Run the
   [concurrent workload](../scale/README.md) with each project’s writer and
   reader on different nodes. Both nodes handle writes and reads. Verify
   image bytes, reject cross-project access and deny read-only robot writes.
2. Push another image to A and obtain a fresh robot grant there. Kill that
   VM without a graceful shutdown. Use the existing grant on B to check the
   original manifest, config and layer. Request a fresh grant on B, check a
   successful read and reject both an upload and an anonymous pull.
3. Push a new private image to B while A is down. Boot an empty replacement
   VM. Require a distinct boot ID, then use the grant from B to verify the
   new manifest and both blobs on the replacement.

The client deliberately switches endpoints. The drill does not measure load
balancer failover, database recovery, geographic replication or physical host
availability. All guests share one runner. QEMU software emulation keeps
this portable without KVM. Its timing is unsuitable for production sizing.

## Run in a disposable environment

Use the [Ubuntu 24.04 regression prerequisites](../README.md#run-the-same-scenarios)
on Linux amd64. Start with a fresh prepared directory in `trial`. The
preparation below installs QEMU, socat and cpio if needed. It extracts
BusyBox and the signed virtual-machine kernel from the runner’s authenticated
Ubuntu package sources. It leaves the running host kernel unchanged.
Run from the repository root as an unprivileged user.

```bash
bash integrations/regression/nodes/prepare.sh "$trial/nodes"
scripts/run-regression.sh "$trial" nodes
jq '{success, distinctBootIDs, replacementVerified, metrics, verifiedPullSeconds}' "$trial/nodes.json"
```

Preparation needs network access. The scenario runs inside a fresh network
namespace with loopback only, no inherited runner credentials and no
production endpoints. Guest Core runs as UID 10000. The private guest
networks have no default route. QEMU restricted user networking forwards
only the three local backend ports to the host and exposes each guest’s Core
on a dedicated loopback port behind the test HTTPS frontend. Private keys
and passwords exist only in the disposable fixture. The report contains
aggregate results and digests. Never publish VM images or service logs.

## Interpret the report

The default smoke profile uses four workers across two projects. It times
20 pushes and 40 pulls with 64 KiB payloads. The optional stress profile
uses eight workers across four projects for 160 pushes and 640 pulls with
256 KiB payloads. Use the same prepared environment.

```bash
scripts/run-regression.sh "$trial" nodes-stress
jq '{success, metrics}' "$trial/nodes-stress.json"
```

Both profiles require every measured operation to finish. The emulated
workload has a 240-second deadline for smoke and 900 seconds for stress,
plus a 20-second p95 ceiling per operation type. The safety deadlines bound
the experiment. Setup, access denials, failure injection and recovery are
outside the throughput sample. `verifiedPullSeconds` covers the direct pull
from B after A has stopped. Success requires both the original and
post-failure images to verify. A missing report indicates an incomplete
run. Discard the runner after the test.
