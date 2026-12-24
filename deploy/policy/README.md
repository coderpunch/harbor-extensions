# Require signed Harbor images at Kubernetes admission

This optional [Kyverno ImageValidatingPolicy](https://kyverno.io/docs/policy-types/image-validating-policy/)
covers one exact registry and project across namespaces. The renderer creates a
policy file only. Building or starting Harbor leaves the cluster unchanged.

On Pod creation and update, including ephemeral container updates, Kyverno
checks matching application, init and ephemeral container images. An image must
be digest-pinned and have three distinct [Cosign v3 signed statements](https://docs.sigstore.dev/cosign/signing/signing_with_containers/)
bound to that digest and publisher.

| Required statement | Check |
| --- | --- |
| `https://sigstore.dev/cosign/sign/v1` | The publisher signed the image itself. |
| `https://slsa.dev/provenance/v1` | The predicate identifies the exact allowed builder in `runDetails.builder.id`. |
| `https://spdx.dev/Document` | The predicate lists packages in an SPDX 2.2 or 2.3 document. |

A missing, invalid or inaccessible statement causes denial. Unsigned BuildKit
metadata alone fails this check. For a multi-platform image, publish the
three statements against the **index digest used by the Pod**. The policy
checks the builder ID and package inventory, without asserting a SLSA level,
SBOM completeness or a vulnerability threshold.

## Render and review

Use Python 3, OpenSSL 3 for public keys and Kyverno 1.20 with its
`policies.kyverno.io/v1` CRDs. Start with a disposable project. Enable the policy
only after publishing signed test images and testing registry access from
Kyverno. Configure trust for Harbor's HTTPS certificate and give Kyverno a
dedicated read-only registry Secret in the Kyverno namespace. Omit
`--pull-secret` for anonymous reads.

For a private signer, pin a trusted **public** key distributed independently
of the image. This mode checks the signatures against that key without a
public transparency log. It explicitly sets `insecureIgnoreTlog` for this
attestor. Restrict write access to the policy and protect the signing key.
Legacy Cosign v2 signature tags are insufficient.

```sh
python3 deploy/policy/render.py \
  --scope harbor.example.org/release \
  --builder https://build.example.org/ci \
  --public-key /trusted/publisher.pub \
  --pull-secret kyverno-harbor > harbor-release.yaml
```

For GitHub Actions keyless signing, replace `--public-key /trusted/publisher.pub`
with the exact workflow identity. This mode requires GitHub's OIDC issuer and
public Rekor verification. Public transparency logs can expose repository and
artifact metadata. Use this mode only when that disclosure is appropriate.

```sh
--github-workflow 'https://github.com/example/repo/.github/workflows/release.yml@refs/heads/main'
```

Set `--builder` to the expected builder ID from your trusted build system.
The policy name is stable for each scope, so changing the signer or builder
for a project replaces the previous trust policy. Review the rendered JSON
(valid YAML), test with the Kyverno CLI, then deploy through GitOps. Verify
the policy is ready and the relevant validating webhook is enabled for all
intended namespaces. Roll back by reverting the policy in GitOps.

This control runs at admission. Direct registry pulls, existing Pods, Kyverno
exclusions and images outside the specified project remain outside this
policy. Cover registry aliases and linked projects separately. Protect
workloads from untrusted registries with a separate allowed-registry policy.
With failure policy `Fail`, an unavailable webhook can block Pod admissions.

## Test without a cluster

```sh
python3 -B deploy/policy/test_render.py
bash deploy/policy/test.sh
```

The second check uses Kyverno CLI 1.20.0, Cosign 3.1.7, crane 0.22.1, Bash,
tar, Python and OpenSSL. It starts a temporary loopback registry, creates
disposable signer keys and signs a synthetic fixture without a public log.
It checks acceptance and denial with real signature verification. The
keyless case checks policy loading and scope only. A trusted GitHub workflow
and a staging cluster are needed for a live keyless trial.
