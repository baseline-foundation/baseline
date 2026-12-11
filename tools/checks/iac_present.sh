#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || exit 2
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || exit 2
found=$(git ls-files | grep -E '(\.tf$|\.tfvars$|k8s/.*\.ya?ml$|.*deployment\.ya?ml$|docker-compose\.ya?ml$|Dockerfile$|playbook.*\.ya?ml$|template\.ya?ml$|Chart\.ya?ml$)' || true)
if [ -z "$found" ]; then echo "FAIL: no tracked declarative configuration found"; exit 1; fi
echo "PASS: declarative configuration tracked in source:"; echo "$found" | head -20
