#!/usr/bin/env bash
# Build the site as it was last published, from the commit of the last deploy that succeeded.
#
#   GH_REPO=owner/name bash tools/last-published.sh <output-directory>
#
# After a merge, the deploy's own tests take most of an hour. Until it ends, the site is rightly
# the release before, so a check that compares it with main would raise a false alarm. Needs gh, and
# a checkout with the full history. The bundle is built by that commit's own script.
set -euo pipefail
out="${1:?usage: last-published.sh <output-directory>}"
sha="$(gh run list --workflow deploy.yml --branch main --status success --limit 1 --json headSha --jq '.[0].headSha')"
case "$sha" in
  *[!0-9a-f]*|'') echo "last-published: GitHub names no successful deploy" >&2; exit 1 ;;
esac
# It must be a commit of main: this decides what "right" looks like.
git merge-base --is-ancestor "$sha" HEAD || { echo "last-published: $sha is not in main's history" >&2; exit 1; }
tree="$(mktemp -d)"
trap 'git worktree remove --force "$tree/at" >/dev/null 2>&1 || true; rm -rf "$tree"' EXIT
git worktree add --quiet --detach "$tree/at" "$sha"
bash "$tree/at/tools/build-site-bundle.sh" "$out"
echo "$sha" > "$out.commit"
echo "last published: ${sha:0:12}"
