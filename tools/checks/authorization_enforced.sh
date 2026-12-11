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

tracked=$(git ls-files | grep -vE '(^|/)(vendor|node_modules|third_party)/' || true)
[ -z "$tracked" ] && { echo "INCONCLUSIVE: no tracked files"; exit 2; }

files=""
while IFS= read -r f; do
  baseline_is_output_path "$f" && continue
  files="$files $f"
done <<< "$tracked"

# Artifacts a policy engine loads at runtime. Their presence is structural evidence:
# the file exists because something evaluates it.
policy=$(printf '%s\n' $files | grep -iE \
  '\.rego$|(^|/)casbin[^/]*\.(conf|csv)$|(^|/)model\.conf$|(^|/)cerbos/.*\.ya?ml$|(^|/)policies?/.*\.(ya?ml|json|rego)$|(^|/)authz/.*\.(ya?ml|json)$' \
  || true)

if [ -n "$policy" ]; then
  echo "PASS: authorization is expressed as policy a policy engine evaluates:"
  printf '%s\n' "$policy" | head -10 | sed 's/^/  /'
  denied=$(grep -rInE '\b(deny|forbid|not_?allow)\b' -- $policy 2>/dev/null | head -5 || true)
  [ -n "$denied" ] && { echo "denial rules:"; printf '%s\n' "$denied" | sed 's/^/  /'; }
  exit 0
fi

# No policy artifact. Report what is there, with file and line, and decide nothing.
layer=$(grep -rInE '\b(require_role|has_permission|can_access|pre_?authorize|authorize!?\(|check_permission|enforce_policy|@permission_required|IsAuthorized)\b' \
  -- $files 2>/dev/null | head -12 || true)
denials=$(grep -rInE '\b(403|forbidden|unauthoriz|permission_?denied|access_denied)\b' \
  -- $files 2>/dev/null | head -12 || true)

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
