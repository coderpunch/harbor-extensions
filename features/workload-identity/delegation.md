# Issuer trust and delegated robot bindings

A Harbor operator selects the issuer, signing keys, mandatory claims, robot
and permitted API access. The project team can change which subject uses
that robot, adjust additional claim rules and pause or activate the binding.
Start with the [disabled example](examples/delegated-robot.json). Its issuer,
IDs, robot name and claims are illustrative. Use a dedicated project robot
and test on an isolated registry.

## Select one public key source

| Binding field | Requirements |
| --- | --- |
| `jwks_url` | Direct HTTPS key set URL. This works when an issuer hosts its keys at a different origin. |
| `discovery_url` | The exact HTTPS issuer URL without its trailing slash followed by `/.well-known/openid-configuration`. Core checks the returned issuer and accepts only an HTTPS `jwks_uri` on the same host and port. Redirects, URL credentials, fragments and queries are refused. |
| `jwks_keys` | A public JWKS object with a `keys` array of 1–32 keys matching the chosen algorithm. Multiple keys require distinct nonempty key IDs. Omit `ca_bundle`. Core verifies these tokens offline and never downloads replacements. |

Use a verified issuer key source. Never paste a private key, client secret
or token. For online sources restrict Core egress and mount any private CA's
public certificate in `ca_bundle`. Parsing a proposed policy makes no network
request. The administrator's key probe works against an effective binding.
For offline keys it returns a count without contacting the issuer.

For planned offline rotation, use distinct key IDs in tokens and include
both old and new public keys. Check the new tokens, then retire the old
keys after their valid tokens expire. For an emergency disable the affected
robot first. A change to keys or issuer rules
must reach every Core mount and any saved replacement. Stored policies must
match mounted trust at startup. Prepare the replacement before switching,
keep traffic isolated while updating incompatible settings, and verify every
replica before reopening traffic.

## Set the mandatory rules

All bindings for an issuer and audience must agree on `issuer_claims` and
`claim_paths`. Every issuer constraint and every additional robot constraint
must match. Identical keys in the two rule sets do not override one another.
The signed subject and single audience always require exact matches.

With `claim_paths` omitted or false, keys are literal top-level names and
the selected claim must be a string. With `claim_paths: true`, a leading
slash selects an object path using JSON Pointer escaping (`~1` for a slash,
`~0` for a tilde). An unprefixed name still selects a top-level member.
Either selects an exact string or one matching member of an all-string array.
Array indexing, numeric coercion, wildcards and regular expressions are
unsupported. For the example, `repository.owner` must equal `demo` and the
`groups` array must include `builder`. A literal period has no path meaning.

## Authorize project managers

1. [Create a password-free project robot](README.md#create-a-new-project-robot-without-a-password).
   Review its permissions, ID, full name and project ID. Use the minimum
   grants. System robots cannot be delegated.
2. Enable [feature management](../administration/README.md) on all replicas.
   Add `delegate_project_id` to the mounted binding. Set `federated_only` and
   `disabled` to true. Add `api_access` only if the workload needs REST access.
   Delegated REST bindings require a unique issuer, audience and subject
   combination, including paused entries. Keep all non-negotiable restrictions
   in `issuer_claims`. A manager can clear every rule in `claims`.
3. With no saved replacement, validate and roll out the mount. For an
   existing live policy, start from a matching password-locked, paused
   binding in both documents. Add `delegate_project_id` first to the mount,
   restart all Core replicas, then add it to the saved policy. Older saved
   policies that omit a new password lock can prevent Core startup. Inspect
   the administrator export before adding locks.
4. Delegation requires an exact mounted username,
   project ID, robot ID and full name, trust policy and REST setting. A
   project manager cannot add a new mapping or select another issuer.
5. Use a human account with native robot read and update permissions plus
   every permission held by the selected robot. Robots granting member
   creation or updates also require project administrator or system
   administrator status. Only visible, editable, active project robots
   qualify. Hidden scanners, robots and solution accounts cannot administer
   these mappings. Check the [Portal guide](../../portal/README.md).

For a direct request use `GET /api/cp/v1/project-identity?project_id=7`.
The response contains `project_id`, `revision`, `writable` and only the
delegated `bindings` the caller may manage. Key material and endpoints
are withheld. Review the issuer rules and grants before sending a JSON
POST to the same URL. Use the exact revision from GET.

```json
{"revision":"4","username":"wi-demo-build","subject":"build:demo","claims":{"groups":"builder"},"disabled":false}
```

All five fields are required. The subject and claim values allow 1,024
UTF-8 bytes each. Use at most 32 keys of 256 bytes each. Avoid surrounding
spaces and control characters. The request limit is 64 KiB. The new
`claims` map replaces all editable rules. An empty map removes them.
Changing the subject or removing restrictions may authorize another
workload. Always check a fresh token and a token missing a mandatory rule.

A successful POST returns the new revision and records the actor, project,
robot ID and binding name in administrator history. HTTP 409 requires a
fresh review. A missing project permission returns 403. GET omits entries
the caller cannot edit. POST rejects such an entry with 403.
For an uncertain result reload before retrying. The binding change leaves
already issued registry tokens valid until their normal expiry.

## Revoke and roll back

Pause a delegated binding with `disabled: true`. A manager can resume it.
To revoke delegation, remove `delegate_project_id` in the effective saved
policy and then the mount. Keep the password lock in both. To block all
access to the robot, disable it in Harbor and review all other bindings.

Before returning to cp.10, disable affected robots. Remove all new fields
from mounted and saved policies. A direct `jwks_url` and equivalent scalar
claim restrictions are required for older bindings. Keep any binding
disabled if the old build cannot enforce its mandatory restrictions.
Maintain a reviewed backup suitable for the exact rollback revision.
