#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
files=$(git ls-files | grep -vE '(^|/)(vendor|node_modules)/' || true)
uses_ai=$(grep -rIlEi '(openai|anthropic|bedrock|vertex[ _-]?ai|azure[ _-]?openai|langchain|llama_index|mistral|cohere)' -- $files 2>/dev/null | head -5 || true)
[ -z "$uses_ai" ] && { echo "NOT APPLICABLE: no AI client library referenced in tracked source"; exit 3; }
prompts=$(git ls-files | grep -iE '(prompts?/|prompts?\.(ya?ml|json|txt|md)|system[-_]prompt)' || true)
inline=$(grep -rIlEi '(system[" ]*:|role["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"']system)' -- $files 2>/dev/null | head -5 || true)
if [ -z "$prompts" ] && [ -z "$inline" ]; then
  echo "FAIL: AI clients are used but no system prompt or model configuration is tracked in source"; exit 1
fi
echo "PASS: prompts and model configuration are version controlled"
[ -n "$prompts" ] && { echo "prompt files:"; echo "$prompts" | head -6; }
[ -n "$inline" ] && { echo "in-source prompt definitions:"; echo "$inline" | head -4; }
