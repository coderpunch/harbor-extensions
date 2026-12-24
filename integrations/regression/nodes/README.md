# Multi-node registry rehearsal

The [weekly rehearsal](../../../.github/workflows/rehearsal.yml) boots the
verified Linux amd64 Core binary in two QEMU guests. Each VM has its own
kernel, boot ID, temporary filesystem and network stack. Both share signing
keys, PostgreSQL, Redis and Distribution. The bootstrap Core stops before
the first guest receives traffic.

One HAProxy process terminates TLS at a single loopback address for the
entire workload. It checks each guest’s Core ping endpoint every 500 ms and
uses round robin routing. Two consecutive failures remove a guest from
service. Two consecutive successes restore it. Clients keep the same
address, certificate and credentials throughout. The harness has read-only
access to HAProxy statistics and never changes routing at runtime.

## What the check proves

1. Require successful HTTP health checks for both guests. Create private
   projects and scoped robot accounts through HAProxy. Run the
   [concurrent workload](../scale/README.md) and verify the pulled bytes.
   Count measured manifest requests using an HAProxy response header.
   Fail unless both guests served successful writes and reads and all
   manifest counts agree with the workload. Check project isolation and
   reject uploads from read-only robots.
2. Publish a separate private image. Observe a fresh robot grant issued by
   A, kill A abruptly and probe the private manifest while HAProxy detects
   the loss. Wait for HAProxy to report A down and B healthy. Use the
   original grant to verify the manifest and both blobs through B. Obtain
   a fresh grant, verify a read, then deny a write and an anonymous read.
3. Publish a new image while A is down. Boot a fresh guest at A’s old
   backend address and require a distinct boot ID. Verify that HAProxy
   readmits it automatically. Use the grant issued by B to retrieve the
   new manifest, config and layer from **both** backends through the same
   loopback address.

Both guests run on a single disposable host. The check cannot establish
physical host availability, database recovery, load balancer redundancy,
geographic replication or production capacity. QEMU uses software emulation
to run without KVM.

## Run in a disposable environment

Use the [Ubuntu 24.04 regression prerequisites](../README.md#run-the-same-scenarios)
on Linux amd64. Start with a fresh prepared directory in `trial`. Preparation
installs QEMU, socat and cpio if needed. It extracts BusyBox, HAProxy, Lua
and a signed virtual-machine kernel from the runner’s authenticated Ubuntu
package sources. The host kernel remains unchanged. HAProxy runs privately
under the test user without enabling a system service.

Run from the repository root as an unprivileged user.

```bash
python3 -I -B integrations/regression/nodes/test_nodes.py
bash integrations/regression/nodes/prepare.sh "$trial/nodes"
scripts/run-regression.sh "$trial" nodes
jq '{success, distinctBootIDs, replacementVerified, metrics, verifiedPullSeconds, loadBalancer}' "$trial/nodes.json"
```

Preparation needs network access. The scenario runs in a fresh network
namespace with loopback only, no inherited runner credentials and no
production endpoints. Guest Core runs as UID 10000. Each guest’s private
network has no default route. QEMU restricted user networking forwards
only the three local backend ports to the host and exposes each Core on a
dedicated loopback port. Only readiness checks contact those ports directly.
Private keys and passwords exist only in the disposable fixture. Publish
only aggregate reports. Never publish VM images or service logs.

## Interpret the report

The default smoke profile uses four workers across two projects. It times
20 pushes and 40 pulls with 64 KiB payloads. The optional stress profile
uses eight workers across four projects for 160 pushes and 640 pulls with
256 KiB payloads. Use the same prepared environment.

```bash
scripts/run-regression.sh "$trial" nodes-stress
jq '{success, metrics, loadBalancer}' "$trial/nodes-stress.json"
```

Both profiles require every measured operation to finish. The emulated
workload has a 240-second deadline for smoke and 900 seconds for stress,
plus a 20-second p95 ceiling per operation type. Setup, denial checks,
failure injection and recovery fall outside the throughput sample.

Version 2 reports add the HAProxy binary digest and routing observations.

| Field | Meaning |
| --- | --- |
| `loadBalancer.traffic` | Successful manifest pushes and pulls per backend during the timed workload |
| `loadBalancer.healthTransitions` | Observed health for slots A and B before loss, after removal and after replacement |
| `loadBalancer.detectionSeconds` | Time from killing A until observing A down and B healthy, including probe overhead |
| `loadBalancer.detectionProbes` | Verified manifest reads and transient HTTP 502, 503 or 504 responses before convergence |
| `verifiedPullSeconds` | Time from killing A to a verified full pull after removal, including detection |
| `loadBalancer.replacementReadySeconds` | Time from starting replacement preparation to observing both slots healthy |

During detection the client sends a private manifest probe immediately after
the VM stops and then at approximately 100 ms intervals. HAProxy can retry
one failed connection on the peer if the request has yet to be sent. It
never replays a request after transmission. The client never retries a probe.
Every probe must return valid content from B, with zero unavailable reads.
The samples cannot rule out shorter interruptions between probes or
establish continuity for an in-flight write. A missing report means the
run did not finish. Discard the runner after testing.
