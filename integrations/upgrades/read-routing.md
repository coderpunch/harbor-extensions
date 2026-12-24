# Keep a reader available during a schema migration

Use an independent read-only Harbor standby to serve OCI pulls while
[the migration](migration.md) stops the stock 2.15 site. The option also
checks the upgraded site before moving the reader alias back. A single
site still needs an outage. **Writes remain blocked on both sites throughout
the change and after success.** Allow time for ordinary client retries.
Cached DNS answers, existing sessions, token issuers and in-flight uploads
can still cause interruptions.

## Prepare the two sites

1. Complete the [stock prerequisites](migration.md#compatibility) and
   [review the migration](migration.md#preview-and-review) first.
   Keep the primary and standby independent, including their databases,
   caches and registry storage. Put the same frozen content, grants and
   policies on the standby. Use the same private hostname for the primary
   throughout. This procedure does not migrate the standby.
2. Set up the [signed DNS route](../availability/README.md#regional-failover-with-dns)
   and test both ingresses with the same traffic alias. Wait for the
   configured TTL to be in effect before the change. Pin both distinct
   alias certificates. Install `dig` and `nsupdate` and use the same private
   maintenance installation for all regional and upgrade procedures.
3. Quiesce replication, maintenance jobs and administrative changes.
   Keep an independent external write fence on **all** paths. Set both
   sites to read-only, drain mutations and verify the backup and restore.
   The only exception to the stock traffic isolation is reviewed pull traffic
   through the alias. Preserve private admin access for checks. Keep direct
   production traffic, all writes and background writers isolated.
4. Review identities and authorization on both sites. The tool compares
   named user and group grants, project visibility, content trust settings
   and vulnerability policy flags. When vulnerability blocking applies,
   it also compares the selected system or project CVE exceptions and
   expiry. Verify robot credentials, system admins, group membership,
   external identity mappings, scan results, allowlists, pull restrictions
   and token signing independently. Verify the same
   client credentials can pull from either ingress and an unauthorized
   client cannot. Use normal outage mode for proxy projects, unverified
   identities, or backends that cannot stream the full inventory directly.
5. Assign a private, stable image to a separate pull-only identity for
   the optional [reader probe](read_probe.py). This is recommended to
   check actual client access. Never use an administrator account for
   the probe. Keep credentials outside the checkout.

## Check the proposed route

Use the Bash `plan` array from [the stock preview](migration.md#preview-and-review).
Load the primary's `HARBOR_USER` and `HARBOR_PASSWORD_FILE`, and the
standby's `HARBOR_STANDBY_USER` and `HARBOR_STANDBY_PASSWORD_FILE` from
the respective trusted site credentials. These administrators need full
inventory visibility and their passwords go only to the named direct
hosts. Keep files private and verify the hostnames before preview.

For the optional private check, also set `HARBOR_READ_USER` and
`HARBOR_READ_PASSWORD_FILE`. The latter must be an operator-owned mode
0600 file. Create a protected JSON file such as `/etc/harbor/reader.json`
with the exact alias, private repository and immutable manifest digest.
Replace all three example values.

```json
{
  "alias": "registry.example.org",
  "repository": "private/check",
  "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111"
}
```

Select a drain interval at least as long as the TTL and sufficient for
your client caches and outstanding reads. The limit is 3,600 seconds.
The example uses 120 seconds after each verified change. To disable the
credentialed probe omit `--read-probe` from both preview and apply.

```bash
route=/etc/harbor/route.json
probe=/etc/harbor/reader.json
source_host=harbor-east.example.org
standby_host=harbor-west.example.org
reads=(--read-source "$source_host" --read-standby "$standby_host"
       --read-route "$route" --read-drain-seconds 120 --read-probe "$probe")
python3 -I -B migrate.py "${plan[@]}" "${reads[@]}" >"$work/reads.json"
```

This preview **uses the network**. It makes signed DNS queries and HTTPS
GETs including token and image requests. It submits no DNS updates,
Kubernetes commands or Harbor configuration changes. The alias must point
to the source. The preview checks both sites and compares all visible
projects, manifests, tags, linked child manifests and blobs by content.
Large sites must budget time and bandwidth for several full reads.
The reader probe obtains separate anonymous and authenticated grants.
Anonymous access must fail with HTTP 401 or 403. The authenticated
manifest must hash to the configured digest. Each request verifies
the normal TLS chain, hostname and pinned certificate before sending
credentials. Redirects are refused.

Review the entire migration, including the route name, primary, pins,
drain interval, project and manifest counts, inventory and access hashes,
and probe identity and content hashes. The new approval covers the
entire plan. Never chain the preview directly into apply.

## Move, migrate and return

Use a private approval record, trusted Kubernetes context and dedicated
SQL probe account as described in [the stock apply procedure](migration.md#apply-a-reviewed-migration).

```bash
python3 -I -B migrate.py "${plan[@]}" "${reads[@]}" \
  --apply "$APPROVAL" --kubeconfig "$KUBECONFIG_FILE" \
  --pg-passfile "$PROBE_PASSFILE" --migration-reviewed \
  --traffic-isolated --read-access-reviewed
```

1. Apply takes a local regional transition lock and repeats the preview.
   After checking approval, image evidence, namespace, Helm, active write
   denials and SQL state it holds the namespace upgrade lock. Both sites
   must pass full comparison and write-denial checks before the first move.
2. A signed compare-and-replace moves the CNAME to the standby. The runner
   verifies the authoritative answer, pinned alias certificate, registry
   challenge, API health and any configured reader probe. It waits out the
   drain and checks access, inventory and both write guards again.
3. The source can now stop. During the two Helm operations a background
   monitor checks the standby, DNS and alias every ten seconds between
   probes. Inventory, ACL and fence checks also run at stage boundaries.
   A failed probe blocks progression at the next gate. An in-flight Helm
   command runs to completion or its timeout.
4. After rollout and schema 190 checks, the runner compares both sites
   again. A conditional signed return includes the same drain and checks.
   Both sites stay read-only. Confirm access from independent client networks,
   wait for client caches, verify the target and arrange the return to
   one writer separately.

## Recover a reader route

Keep writes blocked and inspect the DNS primary, both ingress paths, the
upgrade lock and Helm history. If an acknowledged DNS change fails its
immediate checks, the tool attempts to return the alias to the last
verified reader only after rechecking that reader and confirming the
expected DNS state. This reverses only the read route. An ambiguous
DNS write is never automatically repeated. A migration failure while the
source is offline leaves the alias on the standby. Follow
[stock recovery](migration.md#recover-after-a-failure) to reconcile
the source and the retained lock. Never roll back the images alone.

If the repaired primary and standby are verified, independent and frozen
and the alias still points at the standby, request a **new** handback plan.
Use the same hostnames, route, credentials and drain interval above.
Omit `--probe` only if no reader probe is configured.

```bash
back=(--source "$source_host" --standby "$standby_host"
      --route "$route" --drain-seconds 120 --probe "$probe")
python3 -I -B read_route.py "${back[@]}"
```

Check the source schema, access, data, recovery result, traffic isolation
and proposed route independently. After reviewing the new approval, run

```bash
python3 -I -B read_route.py "${back[@]}" --apply "$RETURN_APPROVAL" --recovery-reviewed
```

Handback changes only the read alias after full parity and fence checks.
It never changes Helm, the upgrade lock, the database or read-only settings.
Inspect both endpoints again before any further operation. Rehearse this
procedure with [the offline exercise](drill_schema.md#rehearse-the-reader-route).
