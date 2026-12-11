#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || exit 2
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 2
# A baseline configuration is whatever declares how this system is built and runs, held
# under version control. For a service that is cloud infrastructure, that is Terraform or
# Kubernetes. For one that is built and deployed by a pipeline, the pipeline definition is
# the configuration — looking only for .tf files missed that, and reported an absence for
# systems whose configuration was sitting in the repository all along.
found=$(git ls-files | grep -E '(\.tf$|\.tfvars$|k8s/.*\.ya?ml$|.*deployment\.ya?ml$|docker-compose\.ya?ml$|Dockerfile$|playbook.*\.ya?ml$|template\.ya?ml$|Chart\.ya?ml$|^\.github/workflows/.*\.ya?ml$|^\.gitlab-ci\.ya?ml$|^(\.circleci/config|azure-pipelines)\.ya?ml$|(^|/)\.htaccess$|(^|/)nginx\.conf$|(^|/)Caddyfile$|(^|/)(vercel|netlify|fly|railway|app)\.(json|toml|ya?ml)$)' || true)
if [ -z "$found" ]; then
  echo "INCONCLUSIVE: no declarative infrastructure is tracked in this repository."
  echo "Infrastructure defined in another repository, or clicked together in a console,"
  echo "both look like this from here, and they are not the same finding. Point the check"
  echo "at the repository that holds the definitions, attest to how infrastructure is"
  echo "managed, or scope the control out in baseline-scope.json with a justification."
  exit 2
fi
echo "PASS: declarative configuration tracked in source:"; echo "$found" | head -20
