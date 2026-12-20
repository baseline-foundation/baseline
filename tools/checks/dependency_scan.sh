#!/usr/bin/env bash
# BL-RA-01 — dependencies are inventoried, pinned and scanned.
#
# 0.5.0 made this PASS when no dependency manifest was tracked, reasoning that a project
# with no manifest has no dependencies. That is false for any system that loads libraries
# from a CDN, vendors a minified file, or builds through a toolchain whose manifest is not
# one of the names below. An absence of a manifest is not an absence of components — the
# same mistake, in the same release, that the not-applicable rule was written to stop.
#
# So: before concluding there is nothing to scan, look for components by other means.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read"; exit 2; }

files=$(git -c core.quotePath=false ls-files || true)
lock=$(printf '%s\n' "$files" | grep -E '(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|requirements\.txt|Pipfile\.lock|go\.sum|Cargo\.lock|composer\.lock|Gemfile\.lock|Package\.resolved|Podfile\.lock|gradle\.lockfile)$' || true)
manifest=$(printf '%s\n' "$files" | grep -E '(^|/)(package\.json|pyproject\.toml|Pipfile|go\.mod|Cargo\.toml|composer\.json|Gemfile|pom\.xml|build\.gradle(\.kts)?|Podfile|Package\.swift)$' || true)

if [ -n "$lock" ]; then
  report=evidence/dependency-scan.json
  if [ ! -f "$report" ]; then
    echo "FAIL: components are pinned but nothing shows they were scanned — no report at $report"
    exit 1
  fi
  # Its age is judged by the validator (Protocol §3.7, evidence.freshness in the check),
  # from a date inside the report or its last commit. Until 0.8.0 this script used the
  # file's modification time, which a fresh clone sets to now, so any clone passed.
  echo "PASS: components pinned by a lockfile and a scan report is present at $report"
  echo "evidence: $report"
  echo "(its age is checked by the validator against the 30-day limit in the check definition)"
  exit 0
fi

if [ -n "$manifest" ]; then
  echo "FAIL: dependencies are declared but not pinned — no lockfile is tracked, so two"
  echo "builds of the same commit can contain different code. Declared in:"
  printf '%s\n' "$manifest" | head -5 | sed 's/^/  /'
  exit 1
fi

# ---- No manifest. That is a claim of no components, so test it. -------------------------
code=$(printf '%s\n' "$files" | grep -vE '(^|/)(vendor|node_modules|third_party)/' || true)

# Only things the browser executes or applies: a script it runs, a stylesheet it loads,
# an @import it follows. NOT <link rel="canonical">, which is a statement about identity
# and loads nothing — the first version of this matched those and would have reported a
# canonical URL as an unpinned dependency.
remote=""
if [ -n "$code" ]; then
  remote=$(baseline_search "$code" -rInE \
    '<script[^>]+src=["'"'"']https?://|<link[^>]*rel=["'"'"'](stylesheet|preload|modulepreload)["'"'"'][^>]*href=["'"'"']https?://|<link[^>]*href=["'"'"']https?://[^>]*rel=["'"'"'](stylesheet|preload|modulepreload)["'"'"']|@import[[:space:]]+(url\()?["'"'"']?https?://') \
    || baseline_search_failed
  remote=$(printf '%s\n' "$remote" | awk 'NF' | sed -n '1,20p')
fi
vendored=$(printf '%s\n' "$files" | grep -E '\.min\.(js|css)$|(^|/)(vendor|third_party|libs?)/' || true)
native=$(printf '%s\n' "$files" | grep -E '\.xcodeproj/|\.xcworkspace/|(^|/)Package\.swift$|(^|/)Podfile$|(^|/)\.gitmodules$|(^|/)Cartfile$' || true)

if [ -z "$remote" ] && [ -z "$vendored" ] && [ -z "$native" ]; then
  echo "PASS: no dependency manifest, no remotely loaded script or stylesheet, no vendored"
  echo "library and no native project file. Nothing third-party enters this system, so"
  echo "there is no component inventory to pin and no transitive surface to scan."
  exit 0
fi

echo "INCONCLUSIVE: no dependency manifest is tracked, but third-party components reach"
echo "this system by other routes. A lockfile's absence is not a component inventory."
if [ -n "$remote" ]; then
  echo
  echo "Loaded at runtime from a remote origin — not pinned by anything in this repository,"
  echo "and whoever controls that origin controls what executes here:"
  printf '%s\n' "$remote" | cut -c1-150 | head -12 | sed 's/^/  /'
  nosri=$(printf '%s\n' "$remote" | grep -vc 'integrity=' || true)
  [ "${nosri:-0}" -gt 0 ] && echo "  → $nosri of these carry no Subresource Integrity hash."
fi
if [ -n "$vendored" ]; then
  echo
  echo "Vendored into the repository, so pinned by commit but invisible to any scanner that"
  echo "reads manifests:"
  printf '%s\n' "$vendored" | head -8 | sed 's/^/  /'
fi
if [ -n "$native" ]; then
  echo
  echo "Native or submodule project files, whose dependencies are resolved outside the"
  echo "manifests this check reads:"
  printf '%s\n' "$native" | head -8 | sed 's/^/  /'
fi
echo
echo "This is inconclusive rather than a failure because the components are real but the"
echo "detection is not definitive, and a scan may exist outside this repository. Pin them,"
echo "add a scan report at evidence/dependency-scan.json, or attest to where they are"
echo "inventoried and scanned."
exit 2
