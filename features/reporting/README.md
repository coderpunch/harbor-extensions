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
   on the same origin. Keep Core and Portal on matching releases. For filtering
   by [organization](../organizations/README.md), enable `HARBOR_ORGANIZATIONS=true`
   on Core as well. The registry overview includes unassigned projects.
3. Verify that an ordinary user and a robot cannot fetch reports. Only signed-in
   user accounts with Harbor system administrator privileges have access. Project
   and organization administrators alone do not qualify.
4. Scan a test image with the project's scanner, then refresh Reports. Start
   with the coverage CSV to locate missing or unsuccessful scans. Check fresh
   high and critical findings and the reported fixed versions. Rebuild and
   rescan affected images to verify remediation.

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
  Native 1.0 and generic 1.1 vulnerability reports are eligible. The latest
  matching task ID wins, with generic 1.1 preferred for ties.
* `missing` means no matching report. `pending` includes scheduled and running
  tasks. `failed` includes errors, stops, missing task history, incomplete
  results and missing or future completion times. When the scanner supplies
  high and critical counts, each must agree with its own linked records.
  A mismatch marks the report as failed and excludes its findings from
  JSON and CSV. If a later scan changed a shared severity, rescan the
  affected image to refresh its report.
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
  report does not evaluate project exceptions or simulate pull authorization.

## Read-only API

Use an authenticated Harbor session on the Core origin.

| GET path | Result |
| --- | --- |
| `/api/cp/v1/reports` | JSON summary, all scoped projects and a page of findings |
| `/api/cp/v1/reports?organization=engineering&project=42&severity=high&limit=25&offset=0` | Scope intersection and the first 25 high findings |
| `/api/cp/v1/reports/export?project=42&severity=critical` | CSV of all matching critical findings |
| `/api/cp/v1/reports/export?kind=coverage&project=42` | CSV per image with scan state, time, pass flag and counts |

`project` takes a positive project ID. `organization` takes an exact organization
name and requires organization support. `severity` accepts `critical`, `high`,
`medium`, `low`, `unknown` or `none`. It filters the findings and `total` only.
Coverage CSV accepts neither severity nor pagination. JSON pages default to 50
items and allow `limit` from 1 to 200 and `offset` from 0 to 100000. Ordering
is severity, artifact ID, then vulnerability record ID. Each request reads
one database snapshot. New scans between requests can change page boundaries.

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
| 404 | Check Core's reporting flag, route and deployed version. |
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
policy counts, CSV exports and overflow handling, then removes the database.
It requires no connection string, live registry, scanner or cloud credentials.
