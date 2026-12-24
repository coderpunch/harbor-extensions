# Manage federated robots in the Portal

Use **Registry tools → Workload identity** as a system administrator to
prepare an issuer policy. Use **Registry tools → Project robots** as an
authorized project user to change a delegated binding. Each account still
gets its permissions from the robot in Harbor.

Set the [Portal flag](README.md) `workloadIdentity` to true. Follow the
[Core rollout](../features/workload-identity/README.md) and check the
[delegation prerequisites](../features/workload-identity/delegation.md)
before saving any changes. Project edits also require feature management
in Core. The Portal's `administration` flag governs the system settings
editor and does not grant project permissions.

## Configure trust as a system administrator

1. Open **Workload identity**. Add a dedicated robot with **Find robots**
   or edit an existing binding. Choose **Issuer and claims → Edit trust**
   beside the desired account in the draft.
2. Check the full robot name and numeric ID. Enter the issuer, a dedicated
   workload audience and an exact token subject. Choose the signing
   algorithm and exactly one key source from the table below.
3. Use **Add issuer claim** for restrictions the delegate must preserve.
   For instance, require an organization ID that confines accepted subjects
   to your organization. Use **Add robot claim** for restrictions that the
   delegate may change, such as the repository or branch. All issuer and
   robot rules must match. Keep issuer rules and the nested claims option
   identical across every binding with that issuer and audience.
4. Leave **Delegated project ID** empty for system administrator control.
   To delegate an eligible federated-only project robot, enter its Harbor
   project ID. The delegate can replace the subject and remove every robot
   claim, so place mandatory restrictions in the issuer rules. System
   robots cannot be delegated. Check the [eligibility rules](../features/workload-identity/delegation.md)
   before enabling delegation.
5. Choose **Apply to draft**. Review the entire JSON, including the static
   password lock and REST access setting. **Validate and download** checks
   the policy in Core and downloads the configuration. Deploy new issuer
   trust, key changes and delegation through the mounted policy on every
   Core replica. If a live replacement policy exists, reconcile it with
   this rollout as described in the Core guide.
6. Reopen the dialog and use **Test keys**. Test the actual login with
   short-lived tokens for both an allowed and an excluded workload. Never
   paste a token or private key into this editor.

| Key source | Configuration |
| --- | --- |
| Public JWKS URL | Supply the trusted HTTPS key endpoint. Configure an optional public CA bundle in the JSON editor. |
| OIDC discovery URL | Use the issuer URL followed by `/.well-known/openid-configuration`. The discovered key URL must use the same HTTPS origin. |
| Offline public JWKS | Paste a JSON Web Key Set with one to 32 public keys for the selected algorithm. Multiple keys require distinct, nonempty `kid` values. This replaces the network URL and removes its CA bundle. Rotate keys through the mounted policy, with an overlap period for existing tokens. |

By default claim names are literal top-level fields and values must be
strings. **Match nested claims and string arrays** enables slash-prefixed
JSON Pointer paths, such as `/team/name`. Inside a field name use `~1` for
a slash and `~0` for a tilde. A string array matches if it contains the
required value. Core traverses objects only. Array indexes and mixed-type
arrays do not match. Review existing literal names beginning with a slash
before enabling the option.

## Change a delegated binding

1. Open the project, then open **Registry tools → Project robots**. Confirm
   the numeric project ID and choose **Load project robots**. Opening the
   tab alone sends no project request.
2. Choose **Edit binding**. Confirm the account, issuer, audience, API
   access and inherited conditions. The panel exposes the exact subject,
   robot claim rows and pause switch. In read-only mode choose **View
   binding** instead.
3. Choose **Review changes**. Check the subject and any rules being
   replaced or removed. **Back** leaves access unchanged. **Confirm**
   saves the full set of editable restrictions for this binding. A
   conflicting revision reloads the current project and discards the
   stale changes.
4. Reload and test sign-in from the workload. A paused binding blocks new
   exchanges and new REST calls. Existing registry tokens can remain usable
   until expiry. To undo an edit, restore the reviewed subject, rules and
   pause state using the latest revision.

A project manager can resume a paused binding. To withdraw delegation,
follow the [revocation steps](../features/workload-identity/delegation.md#revoke-and-roll-back).
Keep the password lock intact.

## Verify access

Use a disposable project and test accounts. Confirm the project manager
can update only the designated binding. Verify that another project and a
user without robot management privileges cannot read or edit it. Confirm
the issuer conditions still reject an excluded workload after a delegate
removes an editable rule.

The project tab uses `/api/cp/v1/project-identity?project_id=<id>`. Core
checks the human user's robot management permissions and current robot
grants on each request. The tab never requests the global issuer policy.
A permission error clears the project editor. An empty result can mean
that no delegated robot meets the current permission checks.

[Browser coverage](test/identity-browser.mjs) uses simulated Core responses
against the packaged Portal. The [registry regression](../integrations/regression/registry/README.md)
exercises authentication with disposable services.
