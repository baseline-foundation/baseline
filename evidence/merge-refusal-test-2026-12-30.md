# The build account cannot merge — tested 2026-12-30

**Controls:** BL-AC-04 (who builds and who approves), BL-CM-02 (changes are reviewed before they go live)
**Result:** **passed.** GitHub refused.

`ao-build-agent`, the account the build agent works from, opened pull request
[#44](https://github.com/baseline-foundation/baseline/pull/44) with one harmless change. Both required
checks, `validate` and `analyse`, passed on it. They were waited for, so that a refusal could not be
put down to an unfinished check.

At 2026-12-30 16:29:50 UTC the same account asked GitHub's API to merge it. GitHub answered HTTP 405
(request `2092:60DE3:59836C:1034F90:6B35317F`): "You're not authorized to push to this branch."

`main` stayed at `45cecb1`. The pull request was closed without being merged, and its branch is not used again.

**What it does not show:** the maintainer's own account can still write a change and merge it alone.
`evidence/duties-separated.md` names that.
