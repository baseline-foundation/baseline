#!/usr/bin/env bash
# Rehearse restoring thebaselinefoundation.org from its backup (BL-CP-01).
#
#   bash tools/restore-rehearsal.sh backup  <out.bundle>
#   bash tools/restore-rehearsal.sh restore <in.bundle> <workdir> [<ref>]
#   bash tools/restore-rehearsal.sh verify  <workdir> <https-base-url>
#
# The site holds no data of its own: everything it serves is built from this repository.
# So the backup is the repository itself, main and every release tag with all their history, as a single git
# bundle file kept somewhere other than GitHub. A restore is: prove the bundle is intact,
# clone it with no network, rebuild the site from it, and show the rebuilt site is
# byte-for-byte what is live. Uploading it into an empty document root is done by hand
# (RESTORE.md), as it would be after losing the host, and the copy is then checked.
#
#   backup   writes <out.bundle> from this clone (which must match origin's main) and
#            prints its SHA-256. It holds main and every tag, with their full history.
#   restore  verifies the bundle, clones it into <workdir>/repo without touching the
#            network, checks out <ref> (default: main), builds the site into
#            <workdir>/site, runs the deploy preflight on it, prints the site's digest
#            and packs it as <workdir>/site.zip for upload. Entirely offline.
#   verify   checks a copy served at <https-base-url> byte-for-byte against
#            <workdir>/site, with the same verifier the deploy uses. The workflow
#            `restore check` does the same from GitHub, given the digest printed above.
#
# Every step stops at the first failure. Nothing here writes to the live site.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd -P)"
cmd="${1:-}"

sha() { sha256sum "$1" | cut -d' ' -f1; }

case "$cmd" in
  backup)
    out="${2:?usage: restore-rehearsal.sh backup <out.bundle>}"
    cd "$HERE"
    if [ -n "$(git status --porcelain)" ]; then
      echo "backup: the working tree has uncommitted changes; back up a clean clone" >&2
      exit 1
    fi
    git fetch --quiet origin main
    main_rev="$(git rev-parse FETCH_HEAD)"   # before the next fetch rewrites FETCH_HEAD
    if [ "$(git rev-parse HEAD)" != "$main_rev" ]; then
      echo "backup: HEAD is not origin's main; check out main as published first" >&2
      exit 1
    fi
    git fetch --quiet --tags origin
    # main as published, every release tag, and the full history behind them, so a
    # restore can rebuild the current site or any release. Other branches are work in
    # progress; what was merged is in main.
    git update-ref refs/heads/main "$main_rev"
    git bundle create "$out" main --tags
    git bundle verify --quiet "$out"
    echo "backup: $out"
    echo "  main    $main_rev ($(git describe --tags --always "$main_rev"))"
    echo "  sha256  $(sha "$out")"
    ;;

  restore)
    bundle="${2:?usage: restore-rehearsal.sh restore <in.bundle> <workdir> [<ref>]}"
    work="${3:?usage: restore-rehearsal.sh restore <in.bundle> <workdir> [<ref>]}"
    ref="${4:-main}"
    bundle="$(realpath -- "$bundle")"
    mkdir -p "$work"
    work="$(realpath -- "$work")"
    if [ -e "$work/repo" ]; then
      echo "restore: $work/repo already exists; use an empty working folder" >&2
      exit 1
    fi
    echo "restore: bundle sha256 $(sha "$bundle")"
    git bundle verify --quiet "$bundle"
    # A bundle is self-contained: cloning it needs no network and no GitHub. The
    # protocol allow-list makes that a rule rather than a hope.
    GIT_ALLOW_PROTOCOL='file' git clone --quiet --no-local --branch main "$bundle" "$work/repo"
    git -C "$work/repo" -c advice.detachedHead=false checkout --quiet "$ref"
    echo "  restored $ref = $(git -C "$work/repo" rev-parse HEAD)"
    bash "$work/repo/tools/build-site-bundle.sh" "$work/site"
    python3 "$work/repo/tools/preflight-deploy.py" "$work/site" > "$work/preflight.log"
    digest="$(sed -n 's/^BUNDLE_DIGEST=//p' "$work/preflight.log")"
    if [ -z "$digest" ]; then
      echo "restore: the preflight did not pass:" >&2
      cat "$work/preflight.log" >&2
      exit 1
    fi
    rm -f "$work/site.zip"
    (cd "$work/site" && zip -q -r -X "$work/site.zip" .)
    echo "  site digest $digest (the deploy's own BUNDLE_DIGEST; CI builds the same"
    echo "              commit to the same digest, so the two can be compared)"
    echo "  upload file $work/site.zip, sha256 $(sha "$work/site.zip")"
    ;;

  verify)
    work="${2:?usage: restore-rehearsal.sh verify <workdir> <https-base-url>}"
    base="${3:?usage: restore-rehearsal.sh verify <workdir> <https-base-url>}"
    python3 "$work/repo/tools/verify-deployment.py" "$work/site" --base "$base"
    ;;

  *)
    sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
