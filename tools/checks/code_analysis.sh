#!/usr/bin/env bash
# BL-SA-01 — first-party code is analysed for security flaws.
#
# Three things, all required:
#   1. a code analyser is configured in the repository (its config, or a workflow that runs
#      it), so the analysis is part of how the code is built and not a one-off;
#   2. its latest results are committed at evidence/code-analysis.sarif.json in SARIF 2.1.0,
#      the format Semgrep, CodeQL, Bandit, gosec and most analysers can write. The validator
#      checks the report's age (Protocol §3.7: 30 days, dated by the run's end time);
#   3. every finding the team has suppressed says why: a SARIF suppression with no
#      justification is a finding hidden, not a finding triaged.
#
# Open findings do not fail this check. This control asks whether the code is analysed;
# whether what the analysis found is fixed in time is BL-SI-01. The count is reported.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git repository"; exit 2; }

files=$(git -c core.quotePath=false ls-files || true)
[ -z "$files" ] && { echo "INCONCLUSIVE: no tracked files"; exit 2; }

# 1. A configured analyser: its config file at the repository root (or CodeQL's under
# .github/codeql/ — commit one to evidence GitHub's CodeQL "default setup", which has no
# file of its own), or a CI workflow that runs one. Comment lines, step names and echo
# lines do not count. (.snyk is Snyk's ignore policy, not evidence Snyk Code runs.)
configs=$(printf '%s\n' "$files" | grep -E '^(\.semgrep\.ya?ml|semgrep\.ya?ml|\.semgrep/[^/]+\.ya?ml|\.bandit|bandit\.ya?ml|\.gosec\.json|sonar-project\.properties|\.github/codeql/[^/]+\.ya?ml|codeql-config\.ya?ml)$' || true)
workflows=$(printf '%s\n' "$files" | grep -E '^(\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml|azure-pipelines\.ya?ml|bitbucket-pipelines\.yml|\.circleci/config\.yml)$' || true)
runners=""
if [ -n "$workflows" ]; then
  hits=$(baseline_search "$workflows" -IHE '(github/codeql-action/analyze|codeql database analyze|semgrep( |$)|semgrep/semgrep|returntocorp/semgrep|bandit -|securego/gosec|gosec |snyk code test|sonar-scanner|SonarSource/sonar|brakeman|njsscan|psalm --taint|phpstan analyse)') \
    || baseline_search_failed
  # A line that only names or prints an analyser does not run one: drop comments, step
  # names and echo lines.
  runners=$(printf '%s\n' "$hits" | grep -vE '^[^:]*:[[:space:]]*(#|(-[[:space:]]*)?name:)|\becho\b' | awk -F: 'NF{print $1}' | sort -u || true)
fi
if [ -z "$configs$runners" ]; then
  echo "FAIL: no code analyser is configured — no analyser config file, and no CI workflow runs one"
  echo "(recognised: Semgrep, CodeQL, Bandit, gosec, Snyk Code, SonarQube/SonarCloud, Brakeman, njsscan, Psalm, PHPStan)"
  exit 1
fi

# 2 and 3. The committed SARIF report and its suppressions.
report=evidence/code-analysis.sarif.json
if [ ! -f "$report" ]; then
  echo "FAIL: an analyser is configured but no results are committed at $report"
  printf '%s\n%s\n' "$configs" "$runners" | awk 'NF' | sed -n '1,5p' | sed 's/^/  configured in: /'
  exit 1
fi
python3 -I - "$report" <<'PY'
import json, sys
path = sys.argv[1]
def unexpected(kind, value, tb):           # a malformed report is a failure of the report,
    print(f"INCONCLUSIVE: {path} could not be interpreted ({kind.__name__}: {value})")
    sys.exit(2)                             # but a crash here is not evidence either way
sys.excepthook = unexpected
try:
    doc = json.load(open(path, encoding="utf-8"))
except (OSError, ValueError) as e:
    print(f"FAIL: {path} is not readable JSON ({e})"); sys.exit(1)
if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
    print(f"FAIL: {path} is not a SARIF 2.1.0 log (version is {doc.get('version') if isinstance(doc, dict) else None!r})")
    sys.exit(1)
runs = doc.get("runs")
if not isinstance(runs, list) or not runs:
    print(f"FAIL: {path} is not a SARIF log (no runs[])"); sys.exit(1)
tools, open_n, suppressed, unjustified = [], 0, 0, []
for run in runs:
    name = (((run.get("tool") or {}).get("driver") or {}).get("name") or "").strip()
    if not name:
        print(f"FAIL: a run in {path} does not name the tool that produced it"); sys.exit(1)
    results = run.get("results")
    if not isinstance(results, list):
        # In SARIF an absent or null results array means results were not computed.
        print(f"FAIL: {name}'s run in {path} has no results array: the analysis did not complete"); sys.exit(1)
    if any(isinstance(inv, dict) and "executionSuccessful" in inv and inv["executionSuccessful"] is not True
           for inv in run.get("invocations") or []):
        print(f"FAIL: {name}'s run in {path} records that it did not execute successfully"); sys.exit(1)
    tools.append(name)
    for res in results:
        # A suppression the team rejected leaves the finding open.
        sups = [s for s in (res.get("suppressions") or []) if s.get("status") != "rejected"]
        if not sups:
            open_n += 1
            continue
        suppressed += 1
        if not any((s.get("justification") or "").strip() for s in sups):
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            where = ((loc.get("artifactLocation") or {}).get("uri") or "?") + ":" + \
                    str((loc.get("region") or {}).get("startLine", "?"))
            unjustified.append(f"{res.get('ruleId', '?')} at {where}")
if unjustified:
    print(f"FAIL: {len(unjustified)} suppressed finding(s) in {path} give no justification:")
    for u in unjustified[:10]:
        print(f"  {u}")
    sys.exit(1)
print(f"PASS: code analysed by {', '.join(sorted(set(tools)))}; results at {path}: "
      f"{open_n} open finding(s), {suppressed} suppressed, each with a justification")
print("(open findings are remediated under BL-SI-01; the report's age is checked by the validator)")
PY
exit $?
