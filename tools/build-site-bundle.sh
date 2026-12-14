#!/usr/bin/env bash
# Build the exact tree that gets published to thebaselinefoundation.org.
#
#   bash tools/build-site-bundle.sh <output-directory>
#
# One definition of what ships, used by CI and by anyone deploying by hand, so the two
# cannot drift. Everything excluded here is excluded for a stated reason — a deploy that
# quietly includes something is how the hosting account's malware scanner ended up
# quarantining an upload.
set -euo pipefail

OUT="${1:?usage: build-site-bundle.sh <output-directory>}"
# Resolved against the caller's directory, before the cd below. It used to be resolved
# after it, so `build-site-bundle.sh catalog` deleted the repository's own catalog/.
OUT="$(realpath -m -- "$OUT")"
cd "$(dirname "$0")/.."
SRC="$(pwd -P)"          # physical path, so a symlinked checkout cannot dodge the test below
# The output directory is deleted and recreated, so it must be neither inside the
# repository nor above it.
case "$OUT/" in "$SRC"/*) inside=1 ;; *) inside=0 ;; esac
case "$SRC/" in "$OUT"/*) above=1 ;; *) above=0 ;; esac
if [ "$inside" = 1 ] || [ "$above" = 1 ] || [ "$OUT" = / ]; then
  echo "build-site-bundle: refusing to build into $OUT: it is inside the repository or" >&2
  echo "contains it, and the output directory is deleted and recreated." >&2
  exit 1
fi

# What ships is the set of files git tracks: a stray untracked file (a .env, an editor
# backup, a half-finished draft) cannot reach the server by being present. Their contents
# are read from the working tree, so a local build includes uncommitted edits to tracked
# files; in CI the working tree is a clean checkout of the commit.
#
# Excluded, and why. Paths are matched from the repository root, so a folder called
# tools/ deeper in the tree is not swept out by accident:
#   .github/           CI; not site content
#   tools/             the check scripts contain the literal credential patterns they
#                      hunt for, so a signature-based upload scanner on shared hosting
#                      quarantines them. The code is served from GitHub instead, and
#                      .well-known/baseline.json points there.
#   DEPLOY.md          internal runbook
#   CNAME, .nojekyll   GitHub Pages artifacts, meaningless on this host
#   .gitignore         not site content
#   __pycache__, *.pyc, .DS_Store   build and OS litter, at any depth
excluded() {
  case "$1" in
    .github/*|tools/*|DEPLOY.md|CNAME|.nojekyll|.gitignore) return 0 ;;
    __pycache__/*|*/__pycache__/*|*.pyc|.DS_Store|*/.DS_Store) return 0 ;;
  esac
  return 1
}

if ! git -C "$SRC" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "build-site-bundle: $SRC is not a git checkout, so there is no tracked-file list" >&2
  echo "to build from. Refusing to guess by copying the folder." >&2
  exit 1
fi

# A submodule's files are not tracked by this repository, so its contents would ship
# unfiltered — its own tools/, its .git file, anything untracked in it. None is expected.
if git -C "$SRC" ls-files -s | awk '$1 == "160000" { found = 1 } END { exit !found }'; then
  echo "build-site-bundle: the repository contains a submodule; its contents are not" >&2
  echo "tracked here and cannot be filtered. Refusing to build." >&2
  exit 1
fi

rm -rf "$OUT"
mkdir -p "$OUT"
list="$(mktemp)"
trap 'rm -f "$list"' EXIT
missing=0
while IFS= read -r -d '' path; do
  excluded "$path" && continue
  if [ ! -e "$path" ] && [ ! -L "$path" ]; then
    echo "build-site-bundle: tracked file missing from the working tree: $path" >&2
    missing=1
    continue
  fi
  printf '%s\0' "$path" >> "$list"
done < <(git -C "$SRC" ls-files -z)
if [ "$missing" -ne 0 ]; then
  echo "build-site-bundle: refusing to build a bundle that differs from the commit." >&2
  exit 1
fi
tar -c -C "$SRC" --null -T "$list" | tar -x -C "$OUT"

# .htaccess must land in the document root. Without it Apache serves .md and .py as
# application/octet-stream and every Adopt link downloads a file instead of showing text.
if [ ! -f "$OUT/.htaccess" ]; then
  echo "build-site-bundle: .htaccess missing from the bundle — the published Markdown and" >&2
  echo "source files would download rather than display. Refusing to build." >&2
  exit 1
fi

count=$(find "$OUT" -type f | wc -l | tr -d ' ')
bytes=$(du -sk "$OUT" | cut -f1)
echo "bundle: $count files, ${bytes}K  →  $OUT"
