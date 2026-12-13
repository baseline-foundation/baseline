#!/usr/bin/env bash
# Shared helpers for Baseline check scripts. Sourced, never run on its own.
#
# Exit codes a check may return:
#   0 pass   1 fail   2 inconclusive
#
# There is no "not applicable" exit code. A check sees an absence of files, which is
# indistinguishable from a system it could not read; scoping a control out is a claim the
# organization makes in baseline-scope.json, with a justification, and it is the only
# place that claim is accepted.

# Paths holding Baseline's own output, declared in baseline-scope.json and passed in by the
# validator. Source-scanning checks skip them: a committed report quotes the string a
# scanner matched, so without this the record of a finding becomes the next finding.
baseline_is_output_path() {
  local f="$1" p
  [ -z "${BASELINE_OUTPUT_PATHS:-}" ] && return 1
  while IFS= read -r p; do
    [ -z "$p" ] && continue
    p="${p%/}"
    case "$f" in
      "$p"|"$p"/*) return 0 ;;
    esac
  done <<< "$BASELINE_OUTPUT_PATHS"
  return 1
}

# Files that declare how a system is provisioned or configured — infrastructure as code,
# container and orchestration definitions, platform manifests.
#
# One definition, used by every check that reasons about infrastructure, because they kept
# drifting apart: chk-iac-present once accepted any .htaccess, and chk-least-functionality
# once accepted any .yaml file at all and then passed for finding no violations in a test
# workflow. "I searched files that could not contain the problem and did not find it" is a
# false pass wearing a search result.
#
# NOT included, deliberately: .htaccess, nginx.conf and web.config. They govern what a
# server permits on a path. That is worth evidence of its own; it is not a statement about
# how the system or the account hosting it is provisioned.
baseline_infra_files() {
  local files="$1"
  printf '%s\n' "$files" | grep -E '(\.tf$|\.tfvars$|\.bicep$|k8s/.*\.ya?ml$|.*deployment\.ya?ml$|(^|/)docker-compose(\.[a-z]+)?\.ya?ml$|(^|/)Dockerfile([.-][A-Za-z0-9_-]+)?$|(^|/)(playbook|site)\.ya?ml$|(^|/)Chart\.ya?ml$|(^|/)(cdk|serverless|template|samconfig)\.(ya?ml|json|toml)$|(^|/)Pulumi\.ya?ml$|(^|/)(vercel|netlify|fly|railway|app|render)\.(json|toml|ya?ml)$|cloudformation.*\.(ya?ml|json)$)' || true
}

# True when a declared value is present and is not a stand-in for one.
baseline_is_real_value() {
  local v
  v=$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
  case "$v" in
    ""|none|n/a|na|null|nil|tbd|todo|pending|unknown|notrecorded|nonerecorded|\
    notapplicable|placeholder|changeme|example|xxx) return 1 ;;
  esac
  return 0
}

# Does this repository actually call an AI model or service?
#
# Mentioning a provider's name is not using one. The first version of this matched any
# occurrence of "anthropic" or "openai", which made Baseline's own check definitions look
# like an AI system and produced a false finding against its own repository — the same
# self-reference bug that made a committed report fail the next secret scan.
#
# So: a declared dependency, or an import, or a client construction. Those are things a
# program does, not words a document contains.
baseline_uses_ai() {
  local files="$1" hits=""
  local names='openai|anthropic|cohere|mistralai|huggingface_hub|transformers|langchain|llama[-_]index|google-generativeai|@google/generative-ai|@ai-sdk'

  # 1. Declared as a dependency.
  local manifests
  manifests=$(printf '%s\n' $files | grep -E '(^|/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|Pipfile|go\.mod|Gemfile|pom\.xml|build\.gradle(\.kts)?|composer\.json|Cargo\.toml)$' || true)
  [ -n "$manifests" ] && hits=$(grep -rIlEi "$names" -- $manifests 2>/dev/null || true)

  # 2. Imported, required, or constructed in source.
  local code
  code=$(grep -rIlEi \
    "(^|[[:space:]])(import|from|require\(|use)[[:space:]].*($names)|\
new[[:space:]]+(OpenAI|Anthropic)\(|\
(OpenAI|Anthropic|AsyncOpenAI|AsyncAnthropic)\(|\
boto3\.client\([\"']bedrock|\
aiplatform\.|azure\.ai\.(inference|openai)" \
    -- $files 2>/dev/null || true)

  printf '%s\n%s\n' "$hits" "$code" | grep -v '^$' | sort -u | head -5
}

# baseline_secret_scan WHAT PATTERN EXCUSE
# Shared by chk-no-secrets-in-repo and chk-ai-keys-not-in-source. Returns 0 pass, 1 fail,
# 2 inconclusive, and prints the findings or the reason.
#
# It searches the committed and staged content of every tracked file (git grep --cached),
# not the work tree, so a file deleted or cleaned in the work tree is still searched, and
# unusual file names are read null-separated. Case is ignored.
#
# Not searched, stated rather than implied: binary files (any file git treats as binary),
# UTF-16 and other non-UTF-8 encodings, submodules, untracked files, git history before the
# current index, and files skipped by rule — lock, sum, minified and map files,
# attestations/, evidence/ and declared output paths. A match is excused only when the
# matched text itself is a placeholder.
#
# Until 0.7.4 these checks passed when they could not search: grep read a pattern beginning
# "-----" as an option and the error was discarded, and an unreadable or empty file list
# meant nothing was searched. Any of those now returns inconclusive, as does a run in which
# no file was in scope.
baseline_secret_skipped() {
  case "$1" in
    *.lock|*.sum|*.min.js|*.map|attestations/*|evidence/*) return 0 ;;
  esac
  baseline_is_output_path "$1"
}

baseline_secret_scan() {
  local what="$1" pattern="$2" excuse="$3"
  command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not available"; return 2; }
  git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree"; return 2; }

  local list out rc result
  list=$(mktemp) && out=$(mktemp) || { echo "INCONCLUSIVE: no temporary file"; return 2; }
  _baseline_secret_scan_body "$what" "$pattern" "$excuse" "$list" "$out"; result=$?
  rm -f "$list" "$out"
  return "$result"
}

_baseline_secret_scan_body() {
  local what="$1" pattern="$2" excuse="$3" list="$4" out="$5" rc

  git ls-files -z -s > "$list" || { echo "INCONCLUSIVE: git could not list the tracked files"; return 2; }
  local inscope=0 skipped=0 modules=0 entry mode path
  while IFS= read -r -d '' entry; do
    mode=${entry%% *}; path=${entry#*$'\t'}
    if [ "$mode" = "160000" ]; then modules=$((modules+1)); continue; fi
    if baseline_secret_skipped "$path"; then skipped=$((skipped+1)); continue; fi
    inscope=$((inscope+1))
  done < "$list"
  if [ "$inscope" -eq 0 ]; then
    echo "INCONCLUSIVE: no tracked file was in scope to search ($skipped skipped by rule, $modules submodule(s)) — searching nothing is not an absence of $what"
    return 2
  fi

  git grep -z -I -n -o -i -E --cached -e "$pattern" > "$out" 2>&1; rc=$?
  if [ "$rc" -ge 2 ]; then echo "INCONCLUSIVE: git grep could not search: $(tr '\0' ' ' < "$out" | head -c 300)"; return 2; fi

  local hits=0 lineno match last=""
  if [ "$rc" -eq 0 ]; then
    while IFS= read -r -d '' path && IFS= read -r -d '' lineno && IFS= read -r match; do
      baseline_secret_skipped "$path" && continue
      [[ "$match" =~ $excuse ]] && continue
      printf '%s:%s:%s\n' "$path" "$lineno" "$match"
      [ "$path" != "$last" ] && { hits=$((hits+1)); last="$path"; }
    done < "$out"
  fi
  if [ "$hits" -gt 0 ]; then echo "FAIL: $hits file(s) contain $what (lines above)"; return 1; fi
  echo "PASS: no $what in $inscope tracked file(s) in scope; $skipped skipped by rule, $modules submodule(s) not searched; binary files are not searched"
  return 0
}
