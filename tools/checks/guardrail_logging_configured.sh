#!/usr/bin/env bash
set -uo pipefail
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
files=$(git ls-files | grep -vE '(^|/)(vendor|node_modules)/' || true)
uses_ai=$(grep -rIlEi '(openai|anthropic|bedrock|vertex[ _-]?ai|azure[ _-]?openai|langchain|llama_index)' -- $files 2>/dev/null | head -5 || true)
[ -z "$uses_ai" ] && { echo "NOT APPLICABLE: no AI client library referenced in tracked source"; exit 3; }
guard=$(grep -rIlEi '\b(guardrail|moderation|content[_-]?filter|safety[_-]?check|policy[_-]?engine|refus|block(ed)?_reason)\b' -- $files 2>/dev/null | head -8 || true)
[ -z "$guard" ] && { echo "FAIL: AI is used but no guardrail, moderation or content filter is present in tracked source"; exit 1; }
logged=$(grep -rIlEi '(log|audit|emit|record|telemetry)' -- $guard 2>/dev/null | head -8 || true)
[ -z "$logged" ] && { echo "FAIL: guardrail present but its decisions are not logged:"; echo "$guard" | head -5; exit 1; }
echo "PASS: guardrail decisions are logged:"; echo "$logged" | head -5
