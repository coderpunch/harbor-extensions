# Planned promotion with managed proxy caches

Use this optional path when **both sites are reachable**, clients and background
writers are isolated, and private hosted projects coexist with private, warmed,
local-only caches. The ordinary hosted-only workflow still refuses proxies.
Automatic disaster recovery, DNS switching and the replication helper do not
consume this plan. Traffic movement is a separate operator action.

## Qualify both installations

- Follow the [availability runbook](README.md) for isolation, backups, queues,
  replication drain, read-only handling and rollback. Use one designated
  maintenance host and checkout with exclusive change control. The script
  lock is local. Prevent deployments, autoscaling and configuration edits
  during this procedure. Remove all old Core replicas before starting.
- Independently provision the same project and user IDs, local Harbor users,
  project roles, organization definitions, project metadata, quotas and
  proxy registry IDs. Use the built-in administrator. No other administrator,
  group grants, robot accounts, organization groups, robot opt-ins or CVE
  exceptions are supported. Leave the standard public library empty.
  All other projects must be private and owned by admin. Enable Organizations
  everywhere and specify the same organization for each proxy on both sites.
- Pin each cache to an independent HTTPS Docker registry, with certificate
  verification enabled and equivalent credentials. Review secret material,
  upstream permissions, URL resolution, trust roots, scanner configuration,
  signing keys, retention and job schedules independently. The API comparison
  covers exposed registry identity and credential principal, project policy,
  scanner identity for vulnerability blocking, roles and membership. It
  cannot prove secret equality or external service behavior.
- Warm all required cache objects on both sites before enabling an inherited
  Cosign requirement or vulnerability threshold. Keep the resulting local-only
  policy in force. Require a working scanner when vulnerability blocking is
  used. Validate scan coverage for every intended media type separately.
  The plan compares the local inventories. It cannot discover objects absent
  from both copies. Reject a cache that is empty, serves misses from upstream,
  contains denied objects, or has inconsistent filter settings. Never relax
  an admission policy on a serving site to make a test pass.
- Create two distinct, non-administrator local witness users on both sites.
  The reader must hold the guest role on every private project. The outsider
  must have no project grants. Reserve these identities solely for this test.
  Every digest and tag must be readable by the guest and denied to the outsider.
- Put each Core replica behind its own authenticated TLS server endpoint
  with a distinct IP and port pair. Use a direct, one-to-one listener with
  no rebalancing or failover. Preserve the public site Host header while
  routing by the specified TLS name. Install trusted CAs on the maintenance
  host. Confirm the IP list against your orchestrator before and after the
  operation. A static list cannot detect omitted or replaced replicas.

## Prepare the review

Create an operator-only JSON file on the maintenance host. Review every
destination independently. The script sends Harbor credentials to the
listed TLS endpoints. Never accept a topology from an untrusted source.
Use one entry per proxy and one direct endpoint per replica, including
every replica behind the public ingress.

```json
{
  "schemaVersion": 1,
  "sites": {
    "east.example.org": [
      {"ip": "10.12.0.21", "port": 8443, "tlsName": "core-a.east.example.org"},
      {"ip": "10.12.0.22", "port": 8443, "tlsName": "core-b.east.example.org"}
    ],
    "west.example.org": [
      {"ip": "10.13.0.21", "port": 8443, "tlsName": "core-a.west.example.org"}
    ]
  },
  "proxies": {
    "cache": {"registry_id": 8, "organization": "mirror", "url": "https://registry.example.org"}
  },
  "reader": "dr-reader",
  "outsider": "dr-outsider"
}
```

Use administrator and witness password files readable only by the operator.
Each variable below holds a file path. Keep the source and target order
unchanged for rollback.

```bash
export HARBOR_SOURCE_USER=admin HARBOR_TARGET_USER=admin
export HARBOR_SOURCE_PASSWORD_FILE=/run/credentials/east-admin
export HARBOR_TARGET_PASSWORD_FILE=/run/credentials/west-admin
export HARBOR_SOURCE_READER_PASSWORD_FILE=/run/credentials/east-reader
export HARBOR_SOURCE_OUTSIDER_PASSWORD_FILE=/run/credentials/east-outsider
export HARBOR_TARGET_READER_PASSWORD_FILE=/run/credentials/west-reader
export HARBOR_TARGET_OUTSIDER_PASSWORD_FILE=/run/credentials/west-outsider
sites=(--source east.example.org --target west.example.org --proxy-plan /run/credentials/proxies.json)
./switchover.py verify "${sites[@]}"
```

Verification and previews perform only GET requests. Account for repeated
full downloads and API authentication on each endpoint. Registry reads may
update access statistics. Review the manifest count and the topology and
authorization fingerprints. Insist on independently verified inventory
coverage and site health before allowing the outage.

## Transition

1. Isolate traffic, stop background writes, finish replication, pause every
   replication policy, drain executions and capture recovery checkpoints.
   Preview the fence with `./switchover.py fence "${sites[@]}"`. After
   reviewing the affected sites, apply with
   `./switchover.py fence "${sites[@]}" --apply "$FENCE_APPROVAL"`.
   Fencing can still close both writers if parity is broken. Require
   `[true, true]` and successful direct and ingress probes.
2. Run `./switchover.py promote "${sites[@]}"`. Review this fresh approval,
   including the policy, exact topology, read-only state and content.
   Apply with `./switchover.py promote "${sites[@]}" --apply "$PROMOTION_APPROVAL"`.
   Apply rechecks parity and submits a deliberately invalid project name
   through both ingress and every direct listener. Fenced sites must give
   Harbor's specific read-only denial. An open writer must reach Harbor's
   exact project name validator. These probes cannot create a project.
3. Require `[true, false]`. After opening the candidate, the tool repeats
   policy and data comparisons, guest pulls, outsider denials and write
   probes. An error triggers an attempt to re-fence the candidate.
   Independently verify both fences on any error, timeout or interrupted
   process. Keep traffic isolated until the operator has verified the only
   writer, reviewed direct and client paths and approved traffic movement.
4. For failback, quiesce and reconcile the original source to the new writer
   first. Recheck caches explicitly. Fence both sites again, then substitute
   `rollback` for `promote` in the preview and apply commands using a new
   rollback approval. Require `[false, true]`. Never reuse an old plan.

## Refusals and recovery

| Refusal | Safe response while traffic stays isolated |
| --- | --- |
| Grant or policy mismatch | Reconcile authorized users, IDs, project grants and policy on the correct copy under separate change control. Recheck both witnesses. |
| Missing or stale cache content | Restore or rebuild the non-serving copy from trusted data. Validate the full required inventory and reapply all protections before retrying. |
| Stale Core or failed probe | Isolate the affected replica, repair its configuration, rebuild the complete endpoint list, then reverify every listener. |
| Missing verification, unsupported identity model or uncertain writer state | Keep both installations isolated. Establish fences independently. Do not override checks or switch DNS. |

Run `python3 -B test_proxy_plan.py` for offline transition and fault tests.
The [availability regression](../regression/availability/check.py) exercises
two disposable sites with real Core, PostgreSQL, Redis and Distribution.
It supplies loopback HTTPS, health and retention registration stubs, and
a Docker-only scanner metadata endpoint. Its OCI fixture exercises Harbor's
non-scannable content behavior. This rehearsal does not execute a vulnerability
scan, establish signature trust, verify production listeners or move DNS.
