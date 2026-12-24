#!/usr/bin/env bash
# BL-PL-03 — the system security plan states every control.
#
# A system security plan names the boundary, how sensitive the system is, its components and
# who is responsible, and says for every control either how it is implemented or why it does
# not apply (SP 800-53 PL-2; choosing and tailoring the control set is PL-10 and PL-11).
# Baseline's scope file is that plan, and the validator emits it as an OSCAL SSP. This check
# reads the scope file the run uses (baseline-scope.json, or --scope) against the crosswalk
# the run uses, and fails when:
#   - there is no scope file, or it is malformed;
#   - the boundary is missing or under 20 characters;
#   - the system's sensitivity is not low, moderate or high, and no impact_level gives the
#     three security objectives;
#   - no components, or no roles, are listed (each component needs a name; each role an id);
#   - a control in the crosswalk has neither an implementation statement nor a
#     not-applicable reason; or has both, unless the statement's status is not-applicable;
#     or a statement says not-applicable with no reason under not_applicable (§6.15);
#   - a statement is under 20 characters, gives no status, or names a responsible_role that
#     is not one of the roles listed;
#   - a not-applicable reason is under 20 characters;
#   - the scope file states a control the crosswalk does not have (a stale plan).
# It reads what the plan says, not whether it is true: that is what the other checks test.
set -uo pipefail
command -v python3 >/dev/null 2>&1 || { echo "INCONCLUSIVE: python3 not on PATH"; exit 2; }
home="${BASELINE_HOME:-}"
[ -n "$home" ] || home="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"   # never the target's own tools
# The scope file this run uses. Set but missing (a mistyped --scope) is a failure: the
# plan the run was told to use does not exist, whatever else is lying in the repository.
scope="${BASELINE_SCOPE-baseline-scope.json}"
[ -n "$scope" ] || scope=baseline-scope.json
crosswalk="${BASELINE_CROSSWALK:-$home/catalog/crosswalk.json}"
if [ ! -f "$scope" ]; then
  echo "FAIL: no scope file ($(basename "$scope")), so there is no security plan: no boundary, no categorization, no statement for any control"
  exit 1
fi
if [ ! -f "$crosswalk" ]; then
  echo "INCONCLUSIVE: the crosswalk ($(basename "$crosswalk")) is not readable, so the plan cannot be compared with the control set"
  exit 2
fi
python3 -I - "$scope" "$crosswalk" "$home" <<'PY'
import os, sys
scope_path, crosswalk_path, home = sys.argv[1], sys.argv[2], sys.argv[3]
sys.path.insert(0, os.path.join(home, "tools", "checks"))
import _records as R
shown = os.path.relpath(scope_path) if not os.path.relpath(scope_path).startswith("..") else os.path.basename(scope_path)
R.fail_on_error(shown)

scope = R.load(scope_path, shown)
crosswalk = R.load(crosswalk_path, os.path.basename(crosswalk_path))
if not isinstance(scope, dict):
    print(f"FAIL: {shown} is not a scope object"); sys.exit(1)
controls = [c.get("id") for c in (crosswalk.get("controls") or []) if isinstance(c, dict)]
if not controls:
    print(f"INCONCLUSIVE: {os.path.basename(crosswalk_path)} lists no controls"); sys.exit(2)
problems = []
LEVELS = {"low", "moderate", "high"}
OBJECTIVES = ("security-objective-confidentiality", "security-objective-integrity", "security-objective-availability")

if not R.text(scope.get("boundary"), 20):
    problems.append("no boundary of at least 20 characters saying what is in scope and what is not")
system = scope.get("system") if isinstance(scope.get("system"), dict) else {}
sens = R.clean(system.get("sensitivity"))
impact = system.get("impact_level") if isinstance(system.get("impact_level"), dict) else {}
if (sens or "").lower() not in LEVELS and not all(
        (R.clean(impact.get(o)) or "").lower() in LEVELS for o in OBJECTIVES):
    problems.append("the system is not categorized: system.sensitivity must be low, moderate or high, or "
                    "system.impact_level must give all three security objectives")
components = scope.get("components")
if not isinstance(components, list) or not components or not all(
        isinstance(c, dict) and R.text(c.get("name")) for c in components):
    problems.append("no components listed, or a component with no name")
roles = scope.get("roles")
role_ids = set()
if not isinstance(roles, list) or not roles:
    problems.append("no roles listed, so no control has anyone responsible for it")
else:
    for r in roles:
        if isinstance(r, dict) and R.text(r.get("id")):
            role_ids.add(R.clean(r["id"]))
        else:
            problems.append("a role with no id")

impl = scope.get("implementation") if isinstance(scope.get("implementation"), dict) else {}
na = scope.get("not_applicable") if isinstance(scope.get("not_applicable"), dict) else {}
STATUSES = {"implemented", "partial", "planned", "alternative", "not-applicable"}
stated = scoped_out = 0
for cid in controls:
    s, n = impl.get(cid), na.get(cid)
    if s is not None and n is not None and not (isinstance(s, dict) and s.get("status") == "not-applicable"):
        problems.append(f"{cid}: has a not-applicable reason and an implementation statement whose status is "
                        f"{s.get('status') if isinstance(s, dict) else None!r}; a statement beside the reason must say not-applicable"); continue
    if n is not None:
        if not R.text(n, 20):
            problems.append(f"{cid}: not-applicable reason under 20 characters")
        else:
            scoped_out += 1
        continue
    if s is None:
        problems.append(f"{cid}: no implementation statement and no not-applicable reason"); continue
    if not isinstance(s, dict):
        problems.append(f"{cid}: the implementation entry is not an object"); continue
    if not R.text(s.get("statement"), 20):
        problems.append(f"{cid}: statement missing or under 20 characters")
    if s.get("status") == "not-applicable":
        problems.append(f"{cid}: status not-applicable with no reason under not_applicable, the only place a control "
                        f"is scoped out (Protocol §6.15)")
    elif s.get("status") not in STATUSES:
        problems.append(f"{cid}: status must be one of {', '.join(sorted(STATUSES))}")
    role = R.clean(s.get("responsible_role"))
    if role is None:
        problems.append(f"{cid}: no responsible_role")
    elif role_ids and role not in role_ids:
        problems.append(f"{cid}: responsible_role {role!r} is not one of the roles listed")
    stated += 1
for cid in sorted((set(impl) | set(na)) - set(controls)):
    if not cid.startswith("$"):
        problems.append(f"{cid}: stated in the scope file but not a control in the crosswalk")

R.finish(problems, [], f"the security plan ({shown})",
         f"the security plan states all {len(controls)} controls: {stated} with an implementation statement and "
         f"an owner, {scoped_out} scoped out with a reason; boundary, categorization, components and roles are set")
PY
exit $?
