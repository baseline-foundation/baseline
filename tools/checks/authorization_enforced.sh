#!/usr/bin/env bash
# Whether a codebase enforces authorization is not a question grep can answer. The
# previous version passed on patch scripts that merely mentioned the word.
#
# So this check passes on one thing only: a policy artifact a policy engine actually
# reads. Where it finds nothing but keywords, it reports them with file and line and
# returns inconclusive — a reader can settle in a minute what a pattern cannot settle
# at all, and a signed attestation at attestations/chk-authorization-enforced.json
# closes it on the record.
set -uo pipefail
. "${BASELINE_HOME:?BASELINE_HOME not set}/tools/checks/_lib.sh"
command -v git >/dev/null 2>&1 || { echo "INCONCLUSIVE: git not on PATH"; exit 2; }
git rev-parse --is-inside-work-tree >/dev/null 2>&1 || { echo "INCONCLUSIVE: not a git work tree"; exit 2; }

tracked=$(git -c core.quotePath=false ls-files | grep -vE '(^|/)(vendor|node_modules|third_party)/' || true)
tracked=$(baseline_drop_toolkit_copies "$tracked")
[ -z "$tracked" ] && { echo "INCONCLUSIVE: no tracked files"; exit 2; }

files=""
while IFS= read -r f; do
  baseline_is_output_path "$f" && continue
  files="$files$f"$'\n'
done <<< "$tracked"

# Artifacts a policy engine loads at runtime. Their presence is structural evidence:
# the file exists because something evaluates it.
policy=$(printf '%s' "$files" | grep -iE \
  '\.rego$|\.cedar$|(^|/)casbin[^/]*\.csv$' \
  || true)
# A YAML, JSON or INI file anywhere counts only when it is written in a policy engine's own format (a Cerbos
# policy, Cedar's JSON form, a Casbin model; tools/checks/infra_scan.py). Living in a folder called policies, or
# mentioning a keyword in a comment, is not enough. Repository settings under .github/ are not authorization.
maybe=$(printf '%s' "$files" | grep -iE '\.(ya?ml|json|ini|conf)$' | grep -vE '(^|/)\.github/' || true)
if [ -n "$maybe" ] && command -v python3 >/dev/null 2>&1; then
  engine=$(printf '%s\n' "$maybe" | tr '\n' '\0' | xargs -0 python3 -I "${BASELINE_HOME}/tools/checks/infra_scan.py" policyformat \
    | grep -E '^(CERBOS|CASBIN|CEDAR) ' | sed 's/^[A-Z]* //') || engine=""
  [ -n "$engine" ] && policy=$(printf '%s\n%s\n' "$policy" "$engine" | awk 'NF' | sort -u)
fi

if [ -n "$policy" ]; then
  # The result rests on the policy files existing; the denial rules are listed for the
  # reader. If that listing fails, the result stands and the output says so.
  listed=1
  denied=$(baseline_search "$policy" -rInE '\b(deny|forbid|not_?allow)\b') || listed=0
  denied=$(printf '%s\n' "$denied" | awk 'NF' | sed -n '1,5p')
  echo "PASS: authorization is expressed as policy a policy engine evaluates:"
  printf '%s\n' "$policy" | head -10 | sed 's/^/  /'
  if [ "$listed" -eq 0 ]; then
    echo "(the denial rules in these files could not be listed: the search failed)"
  elif [ -n "$denied" ]; then
    echo "denial rules:"; printf '%s\n' "$denied" | sed 's/^/  /'
  fi
  exit 0
fi

# No policy artifact. Report what is there, with file and line, and decide nothing.
layer=$(baseline_search "$files" -rInE '\b(require_role|has_permission|can_access|pre_?authorize|authorize!?\(|check_permission|enforce_policy|@permission_required|IsAuthorized)\b') \
  || baseline_search_failed
layer=$(printf '%s\n' "$layer" | awk 'NF' | sed -n '1,12p')
denials=$(baseline_search "$files" -rInE '\b(403|forbidden|unauthoriz|permission_?denied|access_denied)\b') \
  || baseline_search_failed
denials=$(printf '%s\n' "$denials" | awk 'NF' | sed -n '1,12p')

echo "INCONCLUSIVE: no policy artifact found, so this check cannot establish that"
echo "authorization is enforced rather than merely mentioned."
if [ -n "$layer" ]; then
  echo
  echo "Authorization calls appear here — a reviewer can confirm in a minute whether these"
  echo "sit on the request path or are incidental:"
  printf '%s\n' "$layer" | cut -c1-160 | sed 's/^/  /'
else
  echo
  echo "No authorization call sites were found at all, which is itself worth a look."
fi
if [ -n "$denials" ]; then
  echo
  echo "Denial paths referenced here:"
  printf '%s\n' "$denials" | cut -c1-160 | sed 's/^/  /'
fi
echo
echo "To close this on the record: express authorization as policy (OPA, Casbin, Cerbos,"
echo "Oso) so it can be tested, or attest to it at attestations/chk-authorization-enforced.json"
echo "citing the review that confirmed it."
exit 2
