#!/usr/bin/env bash
# BL-CM-01 — a baseline configuration exists and is version controlled.
#
# This check was widened in 0.5.0 to accept .htaccess, nginx.conf and any CI workflow,
# which made a repository pass on five files of web access rules. That was wrong twice
# over: .htaccess declares what a web server permits on a path, not how the system is
# built or provisioned, and a workflow that only runs tests declares nothing about the
# running system either. The widening was done to improve a score. It produced exactly the
# false pass this project exists to prevent, and it is reverted here.
#
# What counts: a declaration a machine acts on to produce or configure the running system.
# Infrastructure as code, container and orchestration definitions, platform manifests, or
# a CI job that demonstrably deploys — the last verified by content, not by filename.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || exit 2
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree, so no file list can be read"; exit 2; }

files=$(git ls-files || true)

# Declarations whose whole purpose is to provision or configure the system.
infra=$(baseline_infra_files "$files")

# A pipeline counts only where it actually deploys. Verified by what the file does.
pipelines=$(printf '%s\n' "$files" | grep -E '^(\.github/workflows/.*\.ya?ml|\.gitlab-ci\.ya?ml|\.circleci/config\.ya?ml|azure-pipelines\.ya?ml|Jenkinsfile|bitbucket-pipelines\.ya?ml)$' || true)
deploying=""
if [ -n "$pipelines" ]; then
  deploying=$(grep -rIlE '(terraform[[:space:]]+apply|kubectl[[:space:]]+apply|helm[[:space:]]+(upgrade|install)|aws[[:space:]]+(s3[[:space:]]+sync|cloudformation|ecs|lambda[[:space:]]+update)|gcloud[[:space:]]+(app|run|functions)[[:space:]]+deploy|az[[:space:]]+webapp|docker[[:space:]]+push|rsync[[:space:]].*(-e[[:space:]]*ssh|::)|scp[[:space:]]|ftp-deploy|deploy-pages|actions/deploy|serverless[[:space:]]+deploy|flyctl[[:space:]]+deploy|netlify[[:space:]]+deploy|vercel[[:space:]]+(deploy|--prod))' \
    -- $pipelines 2>/dev/null || true)
  # lftp's reverse mirror is an upload to a remote host — the deploy used by this project
  # and by much of shared hosting. lftp scripts span lines, so the pattern above cannot see
  # it: require both the tool and a reverse mirror outside a comment in the same file.
  # Installing lftp, or mentioning a mirror in a comment, is not a deploy.
  for wf in $pipelines; do
    if grep -qE '^[^#]*\blftp\b' -- "$wf" 2>/dev/null \
       && grep -qE '^[^#]*\bmirror[[:space:]]+(-R|--reverse)\b' -- "$wf" 2>/dev/null; then
      deploying=$(printf '%s\n%s' "$deploying" "$wf")
    fi
  done
fi

found=$(printf '%s\n%s\n' "$infra" "$deploying" | grep -v '^$' | sort -u || true)

if [ -n "$found" ]; then
  echo "PASS: the system's configuration is declared and version controlled:"
  printf '%s\n' "$found" | head -20 | sed 's/^/  /'
  exit 0
fi

echo "INCONCLUSIVE: no declaration of how this system is built or provisioned is tracked here."
if [ -n "$pipelines" ]; then
  echo
  echo "CI definitions exist but none of them deploys anything — they build or test only,"
  echo "so they describe the pipeline rather than the running system:"
  printf '%s\n' "$pipelines" | head -6 | sed 's/^/  /'
fi
webconf=$(printf '%s\n' "$files" | grep -E '(^|/)(\.htaccess|nginx\.conf|Caddyfile|web\.config)$' || true)
if [ -n "$webconf" ]; then
  echo
  echo "Web server rules are tracked, and they are NOT a baseline configuration for this"
  echo "control — they govern what a server permits on a path, not how the system or the"
  echo "account hosting it is provisioned. They may be evidence for least functionality or"
  echo "for authorization; they are not evidence here:"
  printf '%s\n' "$webconf" | head -6 | sed 's/^/  /'
fi
echo
echo "Infrastructure defined in another repository and infrastructure clicked together in a"
echo "console look identical from here, and they are not the same finding. Point the check at"
echo "the repository that holds the definitions, attest to how the system is provisioned, or"
echo "scope the control out in baseline-scope.json with a justification."
exit 2
