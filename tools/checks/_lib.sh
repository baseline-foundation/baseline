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

# Search the files in a newline-separated list. Prints what grep prints and returns 0
# whether or not anything matched; returns 2 if grep failed or could not read a file.
#
#   hits=$(baseline_search "$files" -rIlE 'pattern') || baseline_search_failed
#
# Until 0.7.5 checks ran `grep ... -- $files 2>/dev/null || true`: a search that failed read
# as "nothing found", and an unquoted list split file names at spaces, so "my app.py" was
# searched as "my" and "app.py". Each name here is passed as one argument.
#
# A tracked file that is not in the work tree (deleted but not yet committed, or a symlink
# to nothing) is searched as it is staged in git's index, under its own name, as the secret
# checks do: the record names a commit, and what the index holds is what that commit and
# the next one contain. Files on disk are searched in batches of 500, so a large repository
# does not exceed the system's limit on the length of one command line.
#
# File lists must come from `git -c core.quotePath=false ls-files`: by default git escapes
# non-ASCII names ("caf\303\251.yaml"), which name no file.
#
# Do not pipe the output into head inside the substitution: head closing early can stop
# grep with SIGPIPE, which is an error. Trim afterwards.
baseline_search() {
  local list="$1" f rc worst=0 i
  shift
  local -a present=() gone=()
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    if [ -e "$f" ]; then present+=("$f"); else gone+=("$f"); fi
  done <<< "$list"
  for ((i = 0; i < ${#present[@]}; i += 500)); do
    rc=0
    grep "$@" -- "${present[@]:i:500}" || rc=$?
    [ "$rc" -gt 1 ] && worst=2
  done
  # Read into a variable first, not piped: grep -l and -q stop reading at the first match,
  # and under pipefail the writer's SIGPIPE would count as a failed search.
  local blob
  for f in ${gone[@]+"${gone[@]}"}; do
    blob=$(git cat-file blob ":$f") || { worst=2; continue; }
    rc=0
    grep -H --label="$f" "$@" - <<< "$blob" || rc=$?
    [ "$rc" -gt 1 ] && worst=2
  done
  return "$worst"
}

# What a check says when baseline_search failed. Finding nothing in files that could not
# be read is not an absence.
baseline_search_failed() {
  echo "INCONCLUSIVE: a search could not read every file it was given (grep's error is"
  echo "recorded with this output), so finding nothing there would not mean nothing is there."
  exit 2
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
# The toolkit's own discovery catalog and code spell out every library name and pattern that
# discovery and these checks look for. A tracked file identical to one of them (the Foundation's
# own repository, or a vendored copy of Baseline) is the toolkit, not the system using any of
# what it names, so it is dropped from a scan, as tools/discover.py drops it. Only files with
# one of those names are compared: an exact copy, or a copy from another Baseline version
# (it carries the marker discover.py looks for near its top), is dropped.
baseline_drop_toolkit_copies() {
  local files="$1" blobs drop="" f rel
  blobs=$(for rel in catalog/discovery.json catalog/applicability.json tools/discover.py \
                     tools/applicability.py tools/selftest_discovery.py; do
            [ -f "$BASELINE_HOME/$rel" ] && git hash-object --no-filters -- "$BASELINE_HOME/$rel" 2>/dev/null
          done)
  if [ -z "$blobs" ]; then printf '%s\n' "$files"; return 0; fi
  while IFS= read -r f; do
    [ -n "$f" ] && [ -f "$f" ] && [ ! -L "$f" ] || continue
    if printf '%s\n' "$blobs" | grep -qxF -- "$(git hash-object --no-filters -- "$f" 2>/dev/null)" \
       || head -c 4096 -- "$f" 2>/dev/null | grep -qaE '"(discovery|applicability)_version"|baseline-toolkit-file: discovery'; then
      drop="$drop$f"$'\n'
    fi
  done < <(printf '%s\n' "$files" | grep -E '(^|/)(discovery\.json|applicability\.json|discover\.py|applicability\.py|selftest_discovery\.py)$' || true)
  if [ -z "$drop" ]; then printf '%s\n' "$files"; return 0; fi
  printf '%s\n' "$files" | grep -vxF -f <(printf '%s' "$drop") || true
}

baseline_uses_ai() {
  local files="$1" hits=""
  # Run by the validator, a check reads discovery's own answer (BASELINE_DISCOVERY), so the check and
  # discovery cannot disagree about whether the product uses AI. Discovery parses manifests; a search
  # cannot do that as well.
  if [ -n "${BASELINE_DISCOVERY:-}" ] && [ -s "${BASELINE_DISCOVERY}" ]; then
    local found rc=0
    found=$(python3 -I - "$BASELINE_DISCOVERY" <<'PY'
import json, sys
try:
    r = json.load(open(sys.argv[1], encoding="utf-8"))["facts"]["ai.in_product"]
except Exception:
    sys.exit(3)   # unreadable: the search below decides instead
if r.get("value") is True:
    paths = [e["path"] for e in (r.get("evidence") or []) if "path" in e]
    print("\n".join(paths[:5]) if paths else "the scope file's facts: ai.in_product answered yes")
PY
) || rc=$?
    [ "$rc" -eq 0 ] && { printf '%s\n' "$found" | awk 'NF'; return 0; }
  fi
  # Run on its own, a check searches for the names discovery detects (catalog/discovery.json,
  # ai.in_product), less a few that are also ordinary words. A search reads text, so it can be fooled
  # where discovery's parsing is not; the validator's run is the one that counts.
  local names
  names=$(python3 -I - "${BASELINE_HOME}/catalog/discovery.json" <<'PY'
import json, re, sys
GENERIC = {"ai", "together", "replicate", "instructor", "guidance", "OpenAI", "jax"}
d = json.load(open(sys.argv[1], encoding="utf-8"))
f = next(x for x in d["facts"] if x["id"] == "ai.in_product")
out = []
for det in f.get("detect") or []:
    if det.get("kind") != "dependency":
        continue
    for n in det["names"]:
        if n in GENERIC:
            continue
        out.append(re.escape(n).replace("\\*", "[A-Za-z0-9_.-]*").replace("\\-", "-").replace("\\@", "@").replace("\\/", "/"))
out += ["google\\.genai"]  # an import name that differs from its package name
print("|".join(sorted(set(out))))
PY
) || return 2
  [ -n "$names" ] || return 2

  # 1. Declared as a dependency.
  local manifests
  manifests=$(printf '%s\n' "$files" | grep -E '(^|/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|Pipfile|go\.mod|Gemfile|pom\.xml|build\.gradle(\.kts)?|composer\.json|Cargo\.toml)$' || true)
  if [ -n "$manifests" ]; then
    hits=$(baseline_search "$manifests" -rIlEi "(^|[^A-Za-z0-9_.-])($names)([^A-Za-z0-9_-]|$)") || return 2
  fi

  # 2. Imported, required, or constructed in source. Each import form is matched as code writes it,
  # starting its line (Python from/import, Java import, Rust use, JavaScript import ... from and
  # require). Matching "from ... anthropic" anywhere in a line read long prose as code: a rendered
  # page joins each paragraph onto one line.
  local id='[A-Za-z0-9_.@/-]*' code
  code=$(baseline_search "$files" -rIlEi \
    "^[[:space:]]*from[[:space:]]+${id}($names)${id}[[:space:]]+import[[:space:]]|\
^[[:space:]]*import[[:space:]]+${id}($names)${id}([[:space:]]*$|[[:space:]]+as[[:space:]]|[[:space:]]*[,;])|\
^[[:space:]]*use[[:space:]]+[A-Za-z0-9_]*($names)[A-Za-z0-9_]*::|\
^[[:space:]]*import[[:space:]].*[[:space:]]from[[:space:]]+[\"'][^\"']*($names)|\
^[[:space:]]*import[[:space:]]+[\"'][^\"']*($names)|\
require\([\"'][^\"']*($names)|\
new[[:space:]]+(OpenAI|Anthropic)\(|\
(OpenAI|Anthropic|AsyncOpenAI|AsyncAnthropic)\(|\
boto3\.client\([\"']bedrock|\
aiplatform\.|azure\.ai\.(inference|openai)") || return 2

  # 3. A model file is tracked: the system loads a model, whatever library it uses.
  local models
  models=$(printf '%s\n' "$files" | grep -iE '\.(onnx|gguf|safetensors|pth|tflite|mlmodel|keras)$' | sed -n '1,5p' || true)
  code=$(printf '%s\n%s\n' "$code" "$models")

  # awk and sed read all their input, so nothing here can be stopped by SIGPIPE.
  printf '%s\n%s\n' "$hits" "$code" | awk 'NF' | sort -u | sed -n '1,5p'
}
