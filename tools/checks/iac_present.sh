#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || exit 2
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 2
found=$(git ls-files | grep -E '(\.tf$|\.tfvars$|k8s/.*\.ya?ml$|.*deployment\.ya?ml$|docker-compose\.ya?ml$|Dockerfile$|playbook.*\.ya?ml$|template\.ya?ml$|Chart\.ya?ml$)' || true)
if [ -z "$found" ]; then
  echo "INCONCLUSIVE: no declarative infrastructure is tracked in this repository."
  echo "Infrastructure defined in another repository, or clicked together in a console,"
  echo "both look like this from here, and they are not the same finding. Point the check"
  echo "at the repository that holds the definitions, attest to how infrastructure is"
  echo "managed, or scope the control out in baseline-scope.json with a justification."
  exit 2
fi
echo "PASS: declarative configuration tracked in source:"; echo "$found" | head -20
