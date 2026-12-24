#!/usr/bin/env bash
# BL-PL-02 — a policy and procedures cover every control family.
#
# Every control family in SP 800-53's moderate baseline opens with the same requirement
# (AC-1, AU-1, ... SR-1; the program-management and PII families, PM and PT, are not here):
# policy and procedures for that family, approved and reviewed. This check reads
# evidence/policy-index.json, which says, family by family, where they are:
#
#   {"reviewed_at": "2026-12-24T15:00:00Z",
#    "review_months": 12,
#    "families": {
#      "AC": {"documents": ["SECURITY.md", "docs/access.md"], "approved_on": "2026-12-24",
#             "approved_by": {"kind": "human", "role": "maintainer"}},
#      "PE": {"not_applicable": "No premises: hosted entirely by a cloud provider ..."}}}
#
# It fails when:
#   - any of the 18 families (AC AT AU CA CM CP IA IR MA MP PE PL PS RA SA SC SI SR) is
#     missing, or an unknown family is listed;
#   - a family has neither documents nor a not_applicable reason (20 characters or more),
#     or has both;
#   - a document is not a file committed in the repository and unchanged since, or an
#     https address with a real host name (a policy kept elsewhere);
#   - an approval is missing, in the future, older than review_months (12 by default, at
#     most 24), or not by a human (Protocol §3.9) in a role the scope file declares (when
#     it declares any);
#   - reviewed_at is missing or in the future; the record is malformed.
# What the documents say is not read: whether they are adequate is chk-policy-approved's
# question, for a person. The validator requires reviewed_at to be no more than 366 days
# old (Protocol §3.7).
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
home="${BASELINE_HOME:-}"
[ -n "$home" ] || home="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"   # never the target's own tools
file=evidence/policy-index.json
if [ ! -f "$file" ]; then
  echo "FAIL: no policy index at $file, so nothing shows which policy covers each control family"
  exit 1
fi
python3 -I - "$file" "$home" "${BASELINE_SCOPE-baseline-scope.json}" <<'PY'
import datetime as dt, os, sys
path, home, scope_path = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(home, "tools", "checks"))
import _records as R
R.fail_on_error(path)

FAMILIES = ["AC", "AT", "AU", "CA", "CM", "CP", "IA", "IR", "MA", "MP", "PE", "PL", "PS", "RA", "SA", "SC", "SI", "SR"]
doc = R.load(path)
problems = []
if not isinstance(doc, dict):
    print(f"FAIL: {path} is not an index object"); sys.exit(1)
now = R.now()
reviewed = R.when(doc.get("reviewed_at"))
if reviewed is None:
    problems.append("no reviewed_at time with a time-zone offset")
elif reviewed > now + R.SKEW:
    problems.append("reviewed_at is in the future")
months = doc.get("review_months", 12)
if isinstance(months, bool) or not isinstance(months, int) or not 1 <= months <= 24:
    problems.append("review_months must be a whole number from 1 to 24"); months = 12
families = doc.get("families")
if not isinstance(families, dict):
    print(f"FAIL: {path} has no families object"); sys.exit(1)

roles = set()
scope_file = scope_path or "baseline-scope.json"
if scope_path and not os.path.isfile(scope_file) and scope_file != "baseline-scope.json":
    problems.append(f"the scope file this run uses ({os.path.basename(scope_file)}) does not exist, so approvers "
                    f"cannot be checked against its roles")
elif os.path.isfile(scope_file):
    scope = R.load(scope_file)
    listed = scope.get("roles") if isinstance(scope, dict) else None
    if listed is not None and not isinstance(listed, list):
        problems.append("the scope file's roles is not a list, so approvers cannot be checked against it")
    for r in listed if isinstance(listed, list) else []:
        if isinstance(r, dict):
            for k in ("id", "title"):
                if R.text(r.get(k)):
                    roles.add(R.clean(r[k]))

committed = R.Committed(exclude=(path,))
today = now.date()
limit_days = round(months * 30.44)
covered, scoped_out = [], []
for fam in sorted(set(families) - set(FAMILIES)):
    problems.append(f"{fam!r} is not a control family (expected {', '.join(FAMILIES)})")
for fam in FAMILIES:
    entry = families.get(fam)
    if entry is None:
        problems.append(f"{fam}: missing; list its policy and procedures, or say why it does not apply"); continue
    if not isinstance(entry, dict):
        problems.append(f"{fam}: not an object"); continue
    na, docs = entry.get("not_applicable"), entry.get("documents")
    if na is not None and docs is not None:
        problems.append(f"{fam}: has both documents and a not_applicable reason; it is one or the other"); continue
    if na is not None:
        if not R.text(na, 20):
            problems.append(f"{fam}: not_applicable needs a reason of at least 20 characters")
        else:
            scoped_out.append(fam)
        continue
    if not isinstance(docs, list) or not docs:
        problems.append(f"{fam}: no documents, and no not_applicable reason"); continue
    for d in docs:
        p = committed.problem(d)
        if p:
            problems.append(f"{fam}: {p}")
    approved = R.day(entry.get("approved_on"))
    if approved is None:
        problems.append(f"{fam}: no approved_on date")
    elif approved > today + dt.timedelta(days=1):     # a day's grace: approval dates are local
        problems.append(f"{fam}: approved_on is in the future")
    elif (today - approved).days > limit_days:
        problems.append(f"{fam}: approved {approved.isoformat()}, more than {months} months ago; review it")
    who = entry.get("approved_by")
    if not isinstance(who, dict):
        problems.append(f"{fam}: approved_by does not say who (kind and role)")
    elif who.get("kind") != "human":
        problems.append(f"{fam}: approved_by is recorded as {who.get('kind')!r}; an AI agent may draft a policy "
                        f"but a human approves it (Protocol §3.9)")
    elif not R.text(who.get("role")):
        problems.append(f"{fam}: approved_by names no role")
    elif roles and R.clean(who["role"]) not in roles:
        problems.append(f"{fam}: approved by {R.clean(who['role'])!r}, which is not a role in the scope file")
    covered.append(fam)

R.finish(problems, committed.pending, "the policy index",
         f"{len(covered)} of 18 control families have approved, current policy documents"
         + (f"; {len(scoped_out)} scoped out with a reason ({', '.join(scoped_out)})" if scoped_out else ""))
PY
exit $?
