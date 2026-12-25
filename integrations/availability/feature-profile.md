# Feature profiles for the Harbor HA chart

A feature profile describes the non-secret configuration a site keeps
across image upgrades. Use it with the [HA procedure](README.md) for Harbor
2.16.0, chart 1.20.0. Both builds must support every selected setting. Start
on a disposable site with working local admin access. Establish compatible
Core replicas before enrolling proxy projects or enabling SAML.

## Choose the settings

An existing site that added only `HARBOR_FEATURE_MANAGEMENT=true` to the
generated Core `extraEnvVars` can use this entire profile.

```json
{
  "schema": "coderpunch.harbor/features-v1",
  "core": {"management": true}
}
```

For additional options, adapt [the example](features.example.json). Remove
unneeded fields. Store the profile in a protected configuration repository.
The upgrade plan includes it verbatim. Never include passwords, tokens,
private keys, raw bindings, endpoints or arbitrary environment entries.
Treat permission to change a Secret reference as control over that feature.

| Field | Accepted inputs |
| --- | --- |
| `core.management`, `core.organizations`, `core.reports` | Boolean switches for the administration, organization and security report APIs |
| `core.reportMaxAgeHours` | Whole hours from 1 to 8760 when reporting is enabled |
| `core.portalDefaults` | With management and `portal.administration` enabled, optional Core defaults for `branding`, `bookmarks` and `workloadIdentity` as booleans. Enabling workload identity requires its policy Secret. |
| `jobSpreadSeconds` | Whole seconds from 0 to 59 on Jobservice |
| `portal` | Public boolean [Portal flags](../../portal/README.md). Omitted flags default to false. Enable matching Core features first. |
| `secrets` | One reference per selected feature. Each has a distinct `name` and an optional array of additional `files`. |

Provision immutable, versioned Kubernetes Secrets in the target namespace.
Use single DNS labels for names. Reserve `ha-` for the platform credentials.
Helm rendering rejects references to the chart's own generated Secrets.
Each reference mounts only its selected
keys under `/etc/harbor/extensions/<feature>/`, read-only with mode 0440
for the Pods' group 10000. Except for `worker`, provide the `config.json`
key. The compiler sets each extension's environment variable to the
corresponding absolute JSON path. Additional keys are plain filenames up
to 127 characters, starting with a letter or digit and allowing letters,
digits, underscores, hyphens and dots. Update the paths inside your JSON
to match. Keep each Secret within Kubernetes size limits.

| Secret entry | Consumer and configuration |
| --- | --- |
| `workloadIdentity` | Core [issuer and robot mappings](../../features/workload-identity/README.md) |
| `saml` | Core [SAML settings](../../features/web-saml/README.md). List one IdP signing certificate in `files`. The example requires `certificate` to point at `/etc/harbor/extensions/saml/idp.pem` in `config.json`. |
| `packages` | Core [package routes](../../features/packages/README.md) with any referenced authorization files |
| `links` | Core [project links](../../features/linked-projects/README.md) |
| `audit` | Core [audit export](../../features/audit/README.md) with any collector credential file |
| `pullPolicy` | Core [pull policy](../../features/policy/README.md) |
| `immutability` | Core [tag protection](../../features/conditional-immutability/README.md) |
| `transfers` | Core and Jobservice share [profiles](../../features/transfers/README.md). Only `config.json` is projected. Enable management and pair this Secret with `worker`. |
| `worker` | Only Jobservice receives the explicitly listed credential files under `/etc/harbor/extensions/worker/`. Put no credentials in the shared profiles. |

## Prepare paired installation files

Use the variables, pinned digests, backing services, access controls and
Secrets described in [Render and deploy](README.md#render-and-deploy).
From `integrations/availability` set `FEATURES` to the reviewed profile.

```bash
set -euo pipefail
umask 077
work=$(mktemp -d)
./chart.sh "$work/upstream.tgz"
python3 -I -B values.py --site "$SITE" --release "$RELEASE" --digests "$DIGESTS" \
  --features "$FEATURES" --chart "$work/upstream.tgz" \
  --prepared-chart "$work/site.tgz" > "$work/site.json"
helm lint "$work/site.tgz" -f "$work/site.json"
helm template harbor "$work/site.tgz" --namespace harbor \
  -f "$work/site.json" > "$work/rendered.yaml"
sha256sum "$work/site.tgz"
```

The pinned chart supports extra environment entries but lacks arbitrary
volume hooks. The compiler checks the upstream SHA-256 before reading the
archive. An environment-only profile keeps those bytes intact. For file
mounts it adds fixed volume entries to the selected templates. Portal
flags add a public ConfigMap with a checksum on the Pod template and a
single-file mount that leaves the adjacent JavaScript assets intact.
The prepared chart is a local derivative. Preserve it with the values,
profile, compiler revision and original archive. Review the rendered diff,
including every reference and the absence of worker credentials on Core.

Use the approved `site.tgz` and `site.json` together with the HA installation
command. Installing the upstream chart with these values alone omits file
mounts. For an existing installation, change feature settings separately
from image updates. Rehearse the change against restored data, follow each
feature's activation and rollback procedure and retain the old versioned
Secrets. A fresh volume name or Secret reference changes the Pod template.
Updating the contents of a referenced Secret in place is unsupported.

## Upgrade and verify

Use [rollout.py](../upgrades/README.md#review-the-offline-plan) with the
original pinned upstream chart and the same `--features` file used during
installation. The CLI derives the paired templates for both builds, binds
the profile and prepared chart digest into approval and checks live settings
before and after a change or rollback. Unknown fields, unrelated Helm drift,
or changes to mount sources stop the procedure. Existing custom Helm
installations must first match the reviewed layout. The standard profile
does not configure RDS IAM, database telemetry, separate Events services
or arbitrary chart overrides.

On a disposable cluster, compare the generated settings with all three
replicas of Core, Portal and Jobservice. Verify the public flags, a local
admin login, an allowed and denied federated pull, a signed SAML login
and a manual transfer with worker-only credentials where enabled. Repeat
after upgrading and after a controlled rollback to a compatible revision.
Confirm a deliberately changed test reference blocks preflight. Review
secret contents and effective permissions separately. The runner never
reads Secret payloads or initiates a sign-in or transfer. Offline tests in
[test_features.py](../upgrades/test_features.py) exercise real charts and
simulated Kubernetes responses. Live cluster acceptance is site-specific.
