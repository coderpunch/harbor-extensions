# Security support

The [support list](maintenance/lines.json) tracks upstream Harbor minor
versions. Use the latest signed build on the appropriate line.

| Line | Purpose | Source |
| --- | --- | --- |
| 2.16 | Current features and security fixes | [main](https://github.com/coderpunch/harbor-extensions/tree/main) |
| 2.15 | Security fixes for existing 2.15.5 installations on chart 1.19.5. This line uses the cp.10 feature set. | [maintenance/2.15](https://github.com/coderpunch/harbor-extensions/tree/maintenance/2.15) |

Both lines use the same signing policy and receive separate daily image
scans. Each successful scan also verifies the release tag against its
signed commit, branch ancestry, protection of the security branch, and
the four signed provenance and SPDX pairs. The job summary identifies
unreleased commits for review. Maintenance releases have their own `v2.15.5-cp.*` tags. Select one
explicitly and check its signed inventory. Use main for new deployments.
Never point 2.15 images at a database already migrated to 2.16.
Older builds remain available for rollback and investigation. Support applies to this repository's four
images. It does not cover a deployment's database, Redis, registry, ingress,
other upstream components or separately installed scanners.

## Reporting a vulnerability

Keep undisclosed findings, tokens, logs and customer data out of public
issues, pull requests and CI artifacts. If **Security → Report a vulnerability**
is available, use that private channel. Otherwise open a public issue asking
only for a private contact. Wait for a private channel before sharing details.
Include the affected tag, digest, platform, configuration and impact.
Report upstream Harbor issues through the
[upstream security policy](https://github.com/goharbor/harbor/security/policy).

## Triage and verification

* Review upstream advisories, dependency updates and [scan results](integrations/regression/README.md#scans-and-notifications).
  Daily Trivy jobs verify the signed inventory for the newest patch and
  build on every listed line. A missing build, incomplete scan or High or
  Critical finding fails the run. An existing release remains available.
  A passing scan covers known database matches for the inspected artifacts.
  Review application logic, configuration and other reports separately.
* On a failure, check the run and affected platform immediately. Record the
  advisory, affected digests and lines, reachability, available mitigation,
  fix status and a responsible maintainer. For an unfixed finding, communicate
  any safe mitigation privately where appropriate and continue tracking the
  upstream fix. Keep the release gate in place.
* Verify patches against the affected build in isolation. Add a regression
  test and check each supported line separately. Coordinate embargoed work
  privately. For a public fix, land the reviewed fix on main first. Use the
  [backport procedure](maintenance/backport.md) for affected older lines.
  Review the patch, check migration and rollback implications and require
  successful pull request CI on each target.
* After release, verify the inventory, all four image signatures and
  attestations, then run **Scan signed Harbor release** from main. Publish
  affected and fixed versions, advisory references and necessary operator
  action once disclosure is authorized. Track deployment verification
  separately. CI never updates a running registry.

## Maintaining older lines

[Renovate](renovate.json) checks both branches. On the security branch
it proposes patches and digest updates, with all four upstream Harbor
pins restricted to 2.15. Review and merge each applicable fix, then
publish the reviewed revision from main. Keep `baseBranchPatterns`,
the version restrictions and the notification labels in sync with
the support list. Run `python3 -B -m unittest discover -s tests/maintenance`
to check this configuration.

Before moving to a new minor, explicitly review which older versions can
still receive fixes. For each retained line, create
`maintenance/<major.minor>` at its last verified commit, require pull request
review and passing CI, and protect it against direct changes, force pushes
and deletion. Update `current` and `security` on main in the minor upgrade.
Keep the previous chart pins, migration tests and toolchain reproducible.
Check the scanner and release workflow against that line's formats before
listing it. Retire a line by documenting its replacement and removal date
in release notes and removing it from `security` through review. There is
no fixed support term or response-time guarantee.

The active maintenance branch requires approval by another reviewer,
passing build and integration checks and complete vulnerability scans.
Its protection also applies to administrators. A new deployment is a
separate operator decision.

For a reviewed backport, check that the target is still protected and that
the exact merge commit has passed CI. From the repository root, set `line`
to a listed security line and `revision` to that 40-character commit SHA.

```bash
gh workflow run image.yml --ref main -f line="$line" -f revision="$revision"
```

The [image workflow](.github/workflows/image.yml) checks the support list,
main revision and protected branch tip before building and again before
signing. It tests the chosen commit, uses main's signing tools and publishes
the release at that commit without replacing the default latest release.
If either branch moves, review the changes and start a new run.
