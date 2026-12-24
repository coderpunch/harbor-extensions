# Conditional tag immutability

Protect tags in Harbor Core according to their last push, last recorded pull
or position among the newest tags in the same repository. This feature is
off by default. It extends the native immutable status used by Harbor's tag
API, manifest upload, tag deletion and artifact deletion checks.

## Configure

Mount [rules.json](examples/rules.json) read-only on each Core replica. Set
`HARBOR_CONDITIONAL_IMMUTABILITY_CONFIG` to its path and restart Core. The
file must contain a nonempty JSON array named `rules`. Core rejects unreadable
files, inputs over 1 MiB, invalid JSON, duplicate or unknown fields,
nonpositive duration strings and rules with no active condition.

| Field | Meaning |
| --- | --- |
| `repository` | Full lowercase path including the project. Use `*` or `?` within a segment and `**` for any number of segments. A single `**` matches all repositories. |
| `pushed_within` | Protect a tag until this interval has elapsed since its last push. |
| `pulled_within` | Protect a tag until this interval has elapsed since its last recorded pull. A tag with no recorded pulls does not match this condition. |
| `keep_last` | Protect the N newest tags in each matched repository. Use an integer from 1 to 100000. Ties in push time are broken by descending tag ID. |

Durations use Go units such as `30m`, `24h` or `168h`. Each rule needs at
least one condition. All conditions and matching rules are additive. An
existing Harbor immutability rule always takes precedence over a mutable
result here. The example protects every tag under `production/**` that was
pushed within a day, pulled within a week or is among the newest five. In
`staging/api` it protects the two newest tags.

## Behavior and verification

Core evaluates the timestamps stored **on the tag**. Pulls by digest do not
refresh a tag's timestamp. Harbor's event processing can delay updates to
the recorded time. New tags can still be created. No rule automatically
deletes or cleans up older tags. A missing timestamp for push protection,
inconsistent repository metadata or failure to determine the ranking leaves
the tag protected. While enabled, Core checks tag mutations again under a
transactional row lock. It refuses a manifest overwrite or artifact deletion
when it cannot retrieve the tags needed to make that decision. With
`keep_last`, evaluating a tag may require one extra query to find the Nth
tag. Review query load before enabling this on large repositories.

For an isolated test, push three distinct tags in sequence to `staging/api`.
Confirm that the newest two cannot be deleted or replaced with a different
digest and that the oldest is mutable unless another Harbor rule protects it.
Check the Harbor tag API with `with_immutable_status=true`. Test each time
window separately with a short duration, confirming the pull timestamp
changed before testing the pull rule.

To disable, remove the environment variable and restart all Core replicas.
The extension writes no policies to Harbor's database.
