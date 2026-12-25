# Pull policy and deployment attestations

Two controls can be enabled independently. Core checks Harbor scan reports
when a client requests a manifest. The [Kyverno admission policy](../../deploy/policy/README.md)
verifies signed provenance and SBOM attestations when Kubernetes workloads
are admitted. Enabling one control does not enable the other.

## Configure Harbor Core

1. Choose a test project containing scannable container images. Register a
   vulnerability scanner, enable scanning on push and schedule recurring scans
   more frequently than the maximum report age. Scan existing images first.
2. Copy [example.json](example.json), substitute your exact Harbor project
   names and remove the example exceptions. Keep the file under administrator
   control. It changes authorization for pulls.
3. Mount the file read-only on every Core replica and set
   `HARBOR_PULL_POLICY_CONFIG` to its absolute path. Restart Core. Missing or
   malformed files, duplicate keys, duplicate projects and invalid severity or
   duration values prevent startup. The setting is off when absent.
4. Check an allowed digest and a denied digest with both a manifest GET and HEAD.
   The additional policy returns HTTP 412 on denial. Recheck an expired report,
   an unscanned tag, and a linked project, if configured. Before production use,
   verify your scanner's timestamp format and scan schedule.
5. To roll back, remove the environment variable from all replicas and restart.
   Existing [Harbor project policies](https://goharbor.io/docs/2.16.0/administration/vulnerability-scanning/deployment-security/)
   remain in effect throughout.

## Rule semantics

| Field | Behavior |
| --- | --- |
| `project` | Exact project name. A linked read must satisfy the requested project's rule and the resolved project's rule against the same digest. |
| `max_scan_age` | Positive Go duration such as `24h`. Both the scanner's RFC 3339 generation timestamp and Harbor's scan completion time must be younger than the limit. |
| `deny_at` | Block findings at or above `Low`, `Medium`, `High` or `Critical`. Findings with missing, unknown or malformed severity block the pull. |
| `fixable_only` | Optional. Apply the severity threshold only to findings with a nonempty fixed version. Defaults to false. |
| `deny_ids` | Optional exact scanner finding IDs to block independently of severity and fix availability. They cannot receive exceptions. |
| `exceptions` | Optional exact digest, finding ID, package and version grants. Each requires a reason and an RFC 3339 `until` time. Expiration is evaluated on every pull. |

Harbor's own CVE allowlist and the additional exceptions are separate. A
grant in one cannot override a denial in the other. The additional checks
prefer Harbor's native report and accept the generic vulnerability report
when no native report exists. Missing, mismatched, failed, malformed, stale
or future-dated reports deny the pull.

High and critical counters must agree with the findings for each severity.
An elevated summary without a corresponding finding also denies the pull.
Harbor reads missing legacy counters as zero, so rescan legacy images with
elevated findings before enabling this policy or upgrading Core. Exceptions
apply only after the scan passes these consistency and freshness checks.

With [security reporting](../reporting/README.md) enabled, a system
administrator can evaluate this additional rule for a direct image digest
from **Registry tools → Reports**. The preview and the registry use the same
evaluator. Compare scanner and report identifiers and both timestamps when
troubleshooting. An `allow` result covers only this direct manifest rule.
Check linked projects and Harbor's own authorization separately.

## Scope and operation

* The [integration](010-scan-policy.patch) runs after the final digest lookup
  and before serving a cached manifest, a conditional 304 or a registry response.
  Like upstream Harbor, it checks the individual manifests of a multi-platform
  image on pull. The index itself remains readable.
* The existing Harbor exemptions for scanner tokens and recognized signature
  accessories remain. Other unscannable non-index artifacts in protected projects
  are denied. Use separate projects for artifacts that cannot be scanned.
* A protected proxy project can serve only local manifests. A first remote pull
  could otherwise return bytes before a local report exists. Prefer scanning
  and promoting artifacts from a separate cache into a protected hosted project.
* This is a manifest pull gate. It does not intercept direct blob downloads,
  block registry pushes or revoke previously downloaded images. Keep registry
  backend access private. Enforce deployment requirements at admission as well.
* Core reads scanner results on each protected manifest request and makes no
  requests to an external policy service. Monitor scan latency and database load
  before broad rollout.
