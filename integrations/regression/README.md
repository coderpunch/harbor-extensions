# Disposable Harbor regression tests

The [image workflow](../../.github/workflows/image.yml) tests pull requests
and code pushes to main. It downloads the same candidate OCI archives used
by the publishing job. A failed gate stops publication. A successful check
does not by itself grant permission to merge a pull request.

## Coverage

| Scenario | What fails the check |
| --- | --- |
| [Registry and latency](registry/README.md) | Anonymous reads, a push by a read-only robot, a failed authenticated push or pull, incorrect federated registry or REST permissions, password restrictions or revocation, wrong OCI bytes, or p95 above 500 ms over 20 warm local pulls of a 64 KiB payload. |
| [Audit delivery](audit/check.py) | Retryable outages lose events, permanent errors loop or the native audit trail differs from the three issued requests. |
| [Durable export](audit/durable.py) | An outage or abrupt restart loses policy changes, creates a journal gap or advances beyond unacknowledged records. |
| [Audit receipts](audit/receipts.py) | Projected Events receipts differ from the Core journal or a restored stream accepts an inconsistent receiver checkpoint. |
| [Runtime scanner](scanner/README.md) | Scanner evidence, signature, pull decisions, SBOMs or exported reports disagree on a disposable registry. |
| [Package review](../package-review/README.md) | The local Trivy gate approves a blocked fixture or rejects the expected format inventory. |
| [Linked replication](../linked-replication/README.md) | Permission checks, ranked selection, copy by digest or conflict handling fail. |
| [Concurrent clients](scale/README.md) | Incorrect private image bytes, cross-project access, incomplete work, excessive latency or a throughput regression in the bounded workload. |
| [Schema change](../upgrades/drill_schema.md) | The packaged SQL fails the pinned checksum for a supported starting schema, loses seeded data, fails a migration probe or cannot restore a pre-upgrade dump. |
| [Jobservice](jobs/check.py) | A revision error, duplicated or unaudited schedule recovery after loss of statistics or Redis data, an incorrect timed execution count, a failed pinned SFTP transfer or a digest mismatch. |
| [Scheduled ModelPack](jobs/model.md) | A worker imports different files than the CLI preview, ignores changed metadata or publishes the wrong digest. |
| [Admin roles](browser/admin_roles.py) | A local or OIDC administrator loses access or a demoted user retains privileged controls or API access after signing in again. |
| [Swagger UI](../../portal/test/swagger-browser.mjs) | The packaged bundle omits API operations, cannot exercise an intercepted request or contacts an external service. |
| [Portal controls](../../portal/test/browser.mjs) | The packaged Portal fails to render or edit bindings, branding, settings, organization controls or reports against simulated responses. |
| [Portal](browser/session.mjs) | A delegate sees system controls or cannot update quotas, a report download fails, branding and change history disagree, or logout fails to revoke access. Playwright serves the packaged Angular files and uses the real Core API. |
| [Organizations and reports](tenancy/check.py) | Membership leaks across projects, a quota exceeds the shared budget, inherited policy permits an unsigned or unscanned pull, a stale write succeeds, a missing scan counts as passing or a scoped CSV differs from the pushed image. |
| [Identity](../access/acceptance/README.md) | Keycloak OIDC sign-in with PKCE, onboarding, role changes, tenant isolation, quota updates or revocation on new grants fail. |
| [Native SAML](saml/check.py) | A direct browser sign-in, mapped group grant, account restriction, replay rejection or sign-out check fails with a disposable SAML identity provider. |
| [Backup capture](../availability/test_capture_live.py) | Core permits writes during capture, the protected snapshot cannot be restored or an expected denial fails. |
| [Availability](availability/check.py) | Two isolated sites disagree on the test artifact, the write fence fails, promotion or rollback fails, or rollback proceeds after divergence. The trial supplies three auxiliary health endpoints. This scenario leaves DNS unchanged. |
| [Regional recovery](../availability/drill.py) | Signed DNS switching or reversal fails, a standby promotes without both fencing and replication evidence, a corrupt archive passes verification, or a fresh installation fails to enforce permissions and serve the private image after losing both sites. |

The latency ceiling catches large slowdowns on one runner. It does not
measure production capacity. The integration scenarios run on Linux amd64.
The build and image scans cover Linux amd64 and arm64. Live cloud accounts,
external SAML providers, independent physical hosts and public DNS changes are outside
these checks.

## Run the same scenarios

Use an unprivileged account on a disposable Ubuntu 24.04 VM. Match the
hosted runner with Docker, Git, Chrome, Node.js, Java 21, jq and sudo.
Set `JAVA_HOME_21_X64` to the JDK directory. Populate `release-out/` with
the current workflow's three `release-input-*` artifacts. The preparation
script installs OS packages and verifies the downloaded dependencies.
Run from the repository root.

```bash
set -euo pipefail
trial=$(mktemp -d)
scripts/prepare-regression.sh "$trial"
bash integrations/regression/scanner/prepare.sh "$trial"
PACKAGE_REVIEW_TRIVY="$trial/bin/trivy" PACKAGE_REVIEW_CACHE="$trial/scanner" \
  bash integrations/package-review/test.sh
for scenario in registry scanner audit durable receipts linked scale schema jobs model \
                portal browser tenancy identity saml admin-roles availability capture recovery; do
  scripts/run-regression.sh "$trial" "$scenario"
done
```

Each scenario runs in a fresh network and PID namespace. The script enables
loopback, drops privileges, clears inherited environment variables and runs
the packaged executable with generated credentials and temporary storage.
Destroy the VM after testing. Never use production passwords or services.

## Weekly rehearsal

Every Sunday at 05:17 UTC, the [rehearsal workflow](../../.github/workflows/rehearsal.yml)
authenticates the current signed release inventory and checks the Core archive
digest before exercising five scenarios. The [stress test](scale/README.md)
uses concurrent readers and writers. The [catalog test](catalog/README.md)
compares private image transfers before and after populating 256 repositories.
Use `catalog-extended` separately to exercise 1,024 repositories.
The [cluster test](cluster/README.md)
interrupts an upload and verifies the surviving and replacement replicas.
The [two-guest trial](nodes/README.md) routes clients through HAProxy,
kills one guest and verifies automatic failover and readmission of its
replacement. Both guests share one runner. The [recovery drill](../availability/drill.py)
uses signed DNS updates and an encrypted backup.

You can also dispatch the rehearsal
on main. Review `weekly-drills` for the release identity, workload timings
and restore measurements. Results expire after 90 days. The candidate job
retains `release-drills` with the smoke and recovery reports for 30 days.
Treat timings as comparisons on the same runner with synthetic data. Measure
recovery objectives separately on a representative backup.

## Scans and notifications

Before signing, the [candidate scan](../../scripts/scan-candidate.sh) checks
each platform of all four components. The [daily scan](../../.github/workflows/scan.yml)
checks the latest signed release on each [supported line](../../SECURITY.md) by digest at 03:23 UTC. Both fail for any
High or Critical finding, including an unfixed one, or for a failed or
incomplete scan. Review lower-severity findings in the JSON reports.
On the current line the gate separately scans Angular and Swagger UI.
Candidate inputs come from both packaged filesystems. A separate pre-release
scan also covers both complete lockfiles, including compiler dependencies. Daily inputs come
from the verified index-level SPDX attestation. Both scans require every
expected npm name and version in the report. The 2.15 maintenance line
predates frontend inventory and retains the eight platform scans.
A failed daily scan leaves existing releases and deployments intact.

The [notification workflow](../../.github/workflows/notify.yml) reports
failed builds, regression checks, publication, weekly rehearsals and daily scans. It sends one
message per failed run attempt with a link to GitHub. Successful and canceled
runs are silent. The workflow runs trusted main code and reads job metadata
only. It never executes a PR checkout or opens artifacts from the failed run.

For a separate installation, create a GitHub Actions environment named
`harbor-alerts` limited to the `main` branch. Store `TELEGRAM_BOT_TOKEN` and
`TELEGRAM_CHAT_ID` as environment secrets. To check routing, open **Actions →
Harbor Telegram alerts → Run workflow** on main and select the confirmation
box. A successful run means Telegram accepted the test message. If delivery
fails, check that workflow's log and the bot's chat permissions.
