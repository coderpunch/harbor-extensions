# Security reports

Open **Registry tools → Reports** as a Harbor system administrator to review
image scan coverage, identify projects with missing controls and find vulnerable
packages. The view reads Harbor's stored scanner results and project settings.
It neither starts scans nor changes pull policy. It provides operational
evidence for a review and cannot certify compliance with CMMC or any standard.

## Enable reporting

1. Set `HARBOR_SECURITY_REPORTS=true` on all Core replicas. Reporting defaults
   to off. It uses Core's existing PostgreSQL connection and creates no tables.
   Set `HARBOR_REPORT_MAX_AGE_HOURS` to a whole number from 1 to 8760 to change
   the 24-hour freshness threshold.
2. Enable `"reports": true` in the [Portal configuration](../../portal/README.md)
   on the same origin. Upgrade Core before Portal. The new Reports view rejects
   results missing the evidence fields. Keep versions matched. For filtering
   by [organization](../organizations/README.md), enable `HARBOR_ORGANIZATIONS=true`
   on Core as well. The registry overview includes unassigned projects.
3. Verify that an ordinary user and a robot cannot fetch reports. Only signed-in
   user accounts with Harbor system administrator privileges have access. Project
   and organization administrators alone do not qualify.
4. Scan a test image with the project's scanner, then refresh Reports. Start
   with the coverage CSV to locate missing or unsuccessful scans. Check fresh
   high and critical findings and the reported fixed versions. Rebuild and
   rescan affected images to verify remediation.
5. To evaluate the optional [pull policy](../policy/README.md), expand a finding
   and choose **Evaluate this manifest**. For a clean or unscanned image,
   expand **Check a manifest against the additional scan policy** and enter
   `project/repository@sha256:…` using the platform digest from the coverage CSV.
   Compare the result with a direct manifest GET and HEAD using a test account.

To disable reporting, remove both reporting flags and restart the affected
services. Existing scans and project policies remain intact. Keep exports in
a location approved for repository names, image digests and vulnerability data.

## Counting rules

* Each image manifest in each repository counts once, including untagged
  images. Tags do not multiply counts. Multi-platform indexes and manifest
  lists are excluded and their stored image manifests count individually.
  Other artifact types are outside this check.
* The scanner comes from `projectScanner` when its registration still exists,
  otherwise from the default registration. Lookup follows Harbor's digest and
  scanner association. A digest in two repositories can have the same report.
  As in the optional pull policy, native 1.0 takes precedence. Generic 1.1
  is used only if the native report is absent, even when a generic scan
  finished later. The latest task ID for the selected report determines status.
* `missing` means no matching report. `pending` includes scheduled and running
  tasks. `failed` includes errors, stops, missing task history, incomplete
  results and missing or future completion times. When the scanner supplies
  high and critical counts, each must agree with its own linked records.
  A mismatch marks the report as failed and excludes its findings from
  JSON and CSV. If a later scan changed a shared severity, rescan the
  affected image to refresh its report.
  Some Trivy versions return an empty severity for clean images. Coverage
  accepts that explicit value only with a generation timestamp, an empty
  vulnerability array, no linked findings and all seven stored counters
  present and zero.
* `scanned` includes fresh and stale successful results. `stale` is the subset
  older than the configured threshold, using Harbor task completion time in
  UTC. `passing` requires a fresh result and no high or critical finding.
  Unknown severities remain visible and do not by themselves block this check.
* Each finding is a linked vulnerability record for one image, including
  package and installed version. Totals count occurrences and can include the
  same CVE many times. The scanner's current normalized records may change
  after a later scan. Totals include stale successful scans. `fixable` counts
  entries with a nonblank fixed version. Results include allowlisted CVEs.
* `auto_scan`, `prevent_vulnerable` and `private` are booleans for each project.
  Summary values count projects, including those with no images. They reflect
  configured scan-on-push, vulnerable-pull prevention and visibility. The
  coverage summary uses fixed criteria regardless of any exceptions.

## Compare a scan with the configured rule

A fresh scan with no high or critical findings can still fail the direct
manifest rule. For example, the scanner may have generated its report too
long before Harbor completed the task. Conversely, a digest-specific
exception may permit a high finding that still counts in the summary.

The assessment calls Core's direct manifest evaluator at the time of the
request. It returns `policy` (`allow`, `deny` or `unconfigured`), `reason`,
`evaluated_at`, and the active `deny_at`, `max_scan_age` and `fixable_only`
settings. `exception_until` is the earliest expiry of any exception used.
The response identifies the selected scan and Harbor task `status` when
available. Fields can be empty or null when there is no rule or report.
Unavailable evidence can cause a denial even when stored findings are visible.
The result grants no access. Harbor permissions, native project controls,
linked project rules, scanner exemptions and deployment admission remain separate.

## Read-only API

Use an authenticated Harbor session on the Core origin.

| GET path | Result |
| --- | --- |
| `/api/cp/v1/reports` | JSON summary, all scoped projects and a page of findings |
| `/api/cp/v1/reports?organization=engineering&project=42&severity=high&limit=25&offset=0` | Scope intersection and the first 25 high findings |
| `/api/cp/v1/reports/export?project=42&severity=critical` | CSV of all matching critical findings |
| `/api/cp/v1/reports/export?kind=coverage&project=42` | CSV per image with scan state, time, pass flag and counts |
| `/api/cp/v1/reports/assessment?project=42&repository=prod%2Fapp&digest=sha256%3A…` | Additional policy for a direct image manifest. Supply the full digest. Only `organization` is optional. |

`project` takes a positive project ID. `organization` takes an exact organization
name and requires organization support. `severity` accepts `critical`, `high`,
`medium`, `low`, `unknown` or `none`. It filters the findings and `total` only.
Coverage CSV accepts neither severity nor pagination. JSON pages default to 50
items and allow `limit` from 1 to 200 and `offset` from 0 to 100000. Ordering
is severity, artifact ID, then vulnerability record ID. Each report or export
reads one database snapshot. Assessments read the current policy and scan.
New scans between requests can change page boundaries and decisions.

Finding JSON and both CSV exports include `scanner_uuid`, `report_uuid`,
`mime_type`, `scan_generated_at` (scanner time), `scanned_at` (Harbor task
completion), `observed_at` (snapshot time) and `organization` (requested
filter or empty). The six new columns follow the existing CSV columns.
The Portal checks totals against project counts before display. Refresh
before exporting if a project has been added or renamed since the page loaded.

The handler allows two concurrent reports per Core replica and a ten-second
database deadline. Scope is limited to 2,000 projects. Exports allow 10,000
rows. Data and response sizes are limited to 16 MiB, with 64 KiB combined
for each finding's identifier, package, installed version and fixed version.
CSV quotes every field and prefixes potential spreadsheet formulas with an
apostrophe. Exports fail as a whole when a limit is exceeded.

| HTTP status | Action |
| --- | --- |
| 400 | Check filters, duplicates and whether organization support is enabled. |
| 403 | Check the signed-in account's system administrator role. |
| 404 | Check the feature flag and route. For assessments, verify the project, scope, full repository and platform digest. |
| 422 | Narrow the scope, reduce page size or review oversized scanner metadata. |
| 429 | Wait for a report slot and retry after the indicated interval. |
| 503 | Check database availability and retry with a smaller scope. |

## Regression checks

From the prepared Harbor `src` directory run `go test ./pkg/cpreports`.
For the database regression, put `initdb` and `pg_ctl` from PostgreSQL 16 on
`PATH` and run the following as an unprivileged user.

```sh
HARBOR_REPORTS_TEST_POSTGRES=true go test -count=1 ./pkg/cpreports
```

The test starts its own temporary PostgreSQL server on a private Unix socket,
runs the pinned Harbor migrations and loads synthetic projects, scans and
findings. It checks filtering, scanner selection, stale and incomplete reports,
native precedence, policy counts, CSV exports and overflow handling, then
removes the database. Run `go test ./pkg/cppolicy` for decisions and exceptions.
It requires no connection string, live registry, scanner or cloud credentials.
