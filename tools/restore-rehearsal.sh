#!/usr/bin/env bash
# Back up thebaselinefoundation.org's source, and restore the site from that backup
# (BL-CP-01). The procedure is in DEPLOY.md, "Restoring from backup".
#
#   bash tools/restore-rehearsal.sh backup  <out.bundle>
#   bash tools/restore-rehearsal.sh restore <in.bundle> <empty-workdir> [<ref>]
#   bash tools/restore-rehearsal.sh verify  <workdir> <https-base-url> [verifier options]
#
# The site holds no data of its own: everything it serves is built from this repository.
# So the backup is the repository as published on GitHub — main and every tag there, with
# their full history — as a single git bundle file, kept somewhere other than GitHub.
#
#   backup   mirrors the published repository into a temporary folder and bundles main
#            and its tags from that mirror, so nothing local (an unpushed commit, a local
#            tag, a stale branch) can enter the backup and no local ref is touched.
#            Prints the commit and the file's SHA-256.
#   restore  verifies the bundle, clones it with no network, checks the clone's
#            integrity, checks out <ref> (default main), builds the site, runs the
#            deploy preflight, prints the site's digest, adds a restore marker (a random
#            value, printed, that proves later that a checked copy is this upload and not
#            the live site) and packs <workdir>/site.zip for upload. Entirely offline: run
#            it under `unshare -rn` (no network at all) where available, as the rehearsal
#            record should show.
#   verify   checks a copy served at <https-base-url> byte-for-byte against
#            <workdir>/site, with no redirects allowed, using this toolkit's verifier.
#            It compares the copy with the offline build only; the workflow `restore check`
#            also compares that build with GitHub's and proves the copy is not the live site.
#
# Every step stops at the first failure. Nothing here writes to the live site.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd -P)"
cmd="${1:-}"

sha() { sha256sum "$1" | cut -d' ' -f1; }

# A path that is neither inside this repository nor above it.
outside_repo() {
  local p="$1"
  case "$p/" in "$HERE"/*) return 1 ;; esac
  case "$HERE/" in "$p"/*) return 1 ;; esac
  return 0
}

case "$cmd" in
  backup)
    out="${2:?usage: restore-rehearsal.sh backup <out.bundle>}"
    out="$(realpath -m -- "$out")"    # before anything changes directory
    if ! outside_repo "$out"; then
      echo "backup: write the bundle outside the repository, not to $out" >&2
      exit 1
    fi
    if [ -e "$out" ]; then
      echo "backup: $out already exists" >&2
      exit 1
    fi
    origin="$(git -C "$HERE" remote get-url origin)"
    # The published repository and nothing else: a clone tracking a fork or a local copy
    # would back up that instead. BASELINE_BACKUP_SOURCE overrides this for the self-test.
    want="${BASELINE_BACKUP_SOURCE:-https://github.com/baseline-foundation/baseline}"
    case "$origin" in
      "$want"|"$want.git"|git@github.com:baseline-foundation/baseline|git@github.com:baseline-foundation/baseline.git) ;;
      *) echo "backup: origin is $origin, not $want; back up the published repository" >&2
         exit 1 ;;
    esac
    mirror="$(mktemp -d)"
    trap 'rm -rf "$mirror"' EXIT
    # What is published, nothing else: a fresh mirror of origin, never this clone's refs.
    git clone --quiet --mirror "$origin" "$mirror/repo.git"
    main_rev="$(git -C "$mirror/repo.git" rev-parse refs/heads/main)"
    git -C "$mirror/repo.git" bundle create --quiet "$out" main --tags
    git -C "$mirror/repo.git" bundle verify --quiet "$out"
    echo "backup: $out"
    echo "  source  $origin"
    echo "  main    $main_rev ($(git -C "$mirror/repo.git" describe --tags --always "$main_rev"))"
    echo "  tags    $(git -C "$mirror/repo.git" tag | wc -l)"
    echo "  sha256  $(sha "$out")"
    ;;

  restore)
    bundle="${2:?usage: restore-rehearsal.sh restore <in.bundle> <empty-workdir> [<ref>]}"
    work="${3:?usage: restore-rehearsal.sh restore <in.bundle> <empty-workdir> [<ref>]}"
    ref="${4:-main}"
    bundle="$(realpath -- "$bundle")"
    work="$(realpath -m -- "$work")"
    if [ -e "$work" ] && [ -n "$(ls -A "$work")" ]; then
      echo "restore: $work is not empty; use an empty working folder" >&2
      exit 1
    fi
    mkdir -p "$work"
    echo "restore: bundle $bundle"
    echo "  sha256  $(sha "$bundle")"
    # Verified in a repository of its own, so the result cannot depend on the folder
    # this is run from.
    git init --quiet "$work/verify"
    git -C "$work/verify" bundle verify --quiet "$bundle"
    # A bundle is self-contained: cloning it needs no network and no GitHub. Line-ending
    # conversion is off, so a machine set to rewrite them cannot break the scripts.
    GIT_ALLOW_PROTOCOL='file' git -c core.autocrlf=false -c core.eol=lf \
      clone --quiet --no-local --branch main "$bundle" "$work/repo"
    git -C "$work/repo" fsck --full --no-progress >/dev/null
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
    # The marker is added after the digest is taken, so the digest still matches a build
    # of the same commit from GitHub. Only this upload has it.
    marker="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    printf '%s\n' "$marker" > "$work/site/restore-marker.txt"
    chmod -R u=rwX,go=rX "$work/site"
    rm -f "$work/site.zip"
    (cd "$work/site" && zip -q -r -X "$work/site.zip" .)
    echo "  site digest $digest"
    echo "  marker      $marker"
    echo "  upload file $work/site.zip, sha256 $(sha "$work/site.zip")"
    ;;

  verify)
    work="${2:?usage: restore-rehearsal.sh verify <workdir> <https-base-url>}"
    base="${3:?usage: restore-rehearsal.sh verify <workdir> <https-base-url>}"
    shift 3   # anything further goes to the verifier, e.g. --retries 1
    # This toolkit's verifier, not the restored commit's: an older release's verifier
    # predates --no-redirects, and the check must be the current one whatever is restored.
    python3 "$HERE/tools/verify-deployment.py" "$work/site" --base "${base%/}" --no-redirects "$@"
    ;;

  *)
    sed -n '5,7p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
