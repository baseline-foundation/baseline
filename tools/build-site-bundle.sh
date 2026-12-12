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
cd "$(dirname "$0")/.."
SRC="$PWD"

# Excluded, and why:
#   .git, .github      version control and CI; not site content
#   tools/             the check scripts contain the literal credential patterns they
#                      hunt for, so a signature-based upload scanner on shared hosting
#                      quarantines them. The code is served from GitHub instead, and
#                      .well-known/baseline.json points there.
#   DEPLOY.md          internal runbook
#   CNAME, .nojekyll   GitHub Pages artifacts, meaningless on this host
#   .gitignore         not site content
EXCLUDES=(
  --exclude='.git'
  --exclude='.github'
  --exclude='tools'
  --exclude='DEPLOY.md'
  --exclude='CNAME'
  --exclude='.nojekyll'
  --exclude='.gitignore'
  --exclude='__pycache__'
  --exclude='*.pyc'
  --exclude='.DS_Store'
)

rm -rf "$OUT"
mkdir -p "$OUT"
tar -c "${EXCLUDES[@]}" -C "$SRC" . | tar -x -C "$OUT"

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
