#!/usr/bin/env bash
# Exit 0 pass, 1 fail, 2 inconclusive. What is searched and what is not: see
# baseline_secret_scan in _lib.sh, and this check's definition.
#
# Matches, ignoring case: an sk- key (OpenAI's sk-, sk-proj- and sk-svcacct- formats, and
# Anthropic's sk-ant-), a Google AIza key, and a quoted value of 12 or more characters
# assigned to OPENAI_, ANTHROPIC_, COHERE_, MISTRAL_, HUGGINGFACE_, GEMINI_ or GROQ_API_KEY.
# Not matched: unquoted values assigned to those names, and other providers' key shapes.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
# The leading class stops "risk-assessment-..." or "task-..." from reading as an sk- key.
PATTERN='(^|[^A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{30,}|(OPENAI|ANTHROPIC|COHERE|MISTRAL|HUGGINGFACE|GEMINI|GROQ)_API_KEY[[:space:]]*[:=][[:space:]]*["'"'"'][^"'"'"'${<]{12,}'
EXCUSE='EXAMPLE|PLACEHOLDER|CHANGEME|REDACTED|xxx'
baseline_secret_scan "AI provider credentials" "$PATTERN" "$EXCUSE"
