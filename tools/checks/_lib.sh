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
