# Prepare a security backport

Use this tool after a public security fix reaches `main`. It previews one
single-parent commit against an existing maintenance branch and can create
a new local review branch. The normal pull request and release checks still
apply. For embargoed reports, keep all work in the private disclosure
process until public release is authorized.

## Review the fix

Use a trusted, complete Git clone. Run from the repository root with
Python 3.11+ and Git. The examples also use Bash, jq and the GitHub CLI.
First confirm that the intended release line is
maintained and affected. Check the advisory, the upstream fix and the
regression test. Identify any prerequisites. Use the single-parent
commit on `main` that contains the complete fix, such as a squash commit.
Handle multi-commit fixes, merge commits and incompatible changes through
manual review.

This example uses `maintenance/2.16` to illustrate a future backport.
Choose an existing `maintenance/<major.minor>` branch listed under
`security` in [the support list](lines.json) on `main`. The release
workflow checks the list, the protected branch and the reviewed SHA.
Replace the line, public CVE or GHSA identifier and full lowercase
commit SHA with reviewed values. The script works from local remote-tracking
refs. Run the fetch separately while connected.

```bash
git fetch --prune origin
plan_dir=$(mktemp -d)
plan="$plan_dir/plan.json"
line=2.16
fix='<40-character SHA on origin/main>'
id='<public advisory ID>'
args=(--line "$line" --commit "$fix" --advisory "$id")
python3 -I -B maintenance/backport.py "${args[@]}" > "$plan"
```

The tool checks the identifier format offline. Confirm the public advisory
and its relationship to the selected commit independently.

The default command tries the change with `git cherry-pick --no-commit`
in a temporary detached worktree. It reads the Harbor version pin from
the tracked `scripts/prepare.sh` before and after applying the patch.
It never sources the script. Conflicts, a changed major or minor version,
empty changes and known duplicates stop the command. Duplicate checks
include ancestry, recorded cherry-pick origins and Git patch equivalence.

Review the plan, including the target commit, resulting paths and exact
diff. The result tree is a local Git object. Re-run the preview if Git
garbage collection removed it.

```bash
jq . "$plan"
base=$(jq -er .plan.base "$plan")
tree=$(jq -er .plan.tree "$plan")
git diff --no-ext-diff --no-textconv "$base" "$tree" --
```

## Create a local review branch

After reviewing the diff, supply the printed approval value explicitly.
It binds the advisory, source, target and result. It detects stale plans
and does not substitute for a maintainer's review.

```bash
approval='<reviewed approval hash>'
python3 -I -B maintenance/backport.py "${args[@]}" --create "$approval"
```

A clean `git cherry-pick -x` records the original SHA. The tool checks the
resulting tree against the preview, then creates the printed branch only
if the observed remote-tracking refs have stayed unchanged. It never
switches the current checkout, stages into its index, publishes a branch
or opens a pull request. It uses a separate worktree with hooks and
recorded conflict resolution disabled. Existing clone configuration,
including Git filters and signing settings, must be trusted.

If a fix conflicts, inspect the maintenance code and adapt it in a
dedicated manual branch. Record the advisory, original SHA, any divergence
and test evidence. Review reverted fixes manually because the original
source or patch may still be present in history.

## Submit for review

Test the backport in its own worktree. Verify that the regression fails
on the affected build and passes on the proposed fix. Check that the
patch preserves the line's supported configuration and data format.
Before publishing, refresh the target and compare its SHA with the
reviewed base. If it changed, review the new target and prepare an
updated candidate. Set `review_notes` to the path of your reviewed,
public pull request description. Include the public advisory URL,
affected versions, fix SHA, test results, compatibility risks and
rollback instructions. Keep credentials, private issue details and
unpublished findings out of the branch and pull request.

```bash
review_notes='<path to public pull request description>'
test -s "$review_notes" || exit 1
branch=$(jq -er .plan.branch "$plan")
git fetch origin
test "$(git rev-parse "origin/maintenance/$line")" = "$base" || exit 1
test "$(git rev-parse "refs/heads/$branch^{tree}")" = "$tree" || exit 1
git push origin "refs/heads/$branch:refs/heads/$branch"
gh pr create --base "maintenance/$line" --head "$branch" \
  --title "Backport $id to $line" --body-file "$review_notes"
```

Release only after review and CI pass.
