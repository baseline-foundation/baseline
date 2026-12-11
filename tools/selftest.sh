#!/usr/bin/env bash
# Baseline self-test. Everything CI runs, runnable locally in one command.
#   bash tools/selftest.sh
set -uo pipefail
cd "$(dirname "$0")/.."
fail=0
step() { printf "\n\033[1m%s\033[0m\n" "$1"; }
ok()   { echo "  ok   $1"; }
bad()  { echo "  FAIL $1"; fail=1; }

step "1. every JSON file parses"
python3 - <<'PY' || fail=1
import json, glob, sys
bad=[]
for f in glob.glob("**/*.json", recursive=True):
    try: json.load(open(f))
    except Exception as e: bad.append(f"{f}: {e}")
print("  ok   " + str(len(glob.glob('**/*.json', recursive=True))) + " JSON files parse" if not bad else "\n".join("  FAIL "+b for b in bad))
sys.exit(1 if bad else 0)
PY

step "2. crosswalk and check registry agree"
python3 - <<'PY' || fail=1
import json, glob, sys
cw = json.load(open("catalog/crosswalk.json"))
have = {json.load(open(p))["id"] for p in glob.glob("checks/chk-*.json")}
want = {c for ctl in cw["controls"] for c in ctl["checks"]}
problems = []
if want - have: problems.append(f"crosswalk references missing checks: {sorted(want-have)}")
if have - want: problems.append(f"checks referenced by no control: {sorted(have-want)}")
for p in glob.glob("checks/chk-*.json"):
    c = json.load(open(p))
    ids = {x["id"] for x in cw["controls"]}
    for ctl in c["controls"]:
        if ctl not in ids: problems.append(f"{c['id']} tags unknown control {ctl}")
    if c["kind"] == "deterministic" and not (c.get("run") or {}).get("command"):
        problems.append(f"{c['id']} is deterministic with no run.command")
    if c["kind"] == "judgment" and not c.get("question"):
        problems.append(f"{c['id']} is a judgment check with no question")
print("\n".join("  FAIL " + p for p in problems) if problems
      else f"  ok   {len(cw['controls'])} controls, {len(have)} checks, all references resolve")
sys.exit(1 if problems else 0)
PY

step "3. check scripts are executable and parse"
for f in tools/checks/*.sh; do
  [ -x "$f" ] || bad "$f is not executable"
  bash -n "$f" 2>/dev/null || bad "$f has a syntax error"
done
[ "$fail" -eq 0 ] && ok "$(ls tools/checks/*.sh | wc -l | tr -d ' ') check scripts"

step "4. validator runs end to end, against a fixture and against itself"
tmp=$(mktemp -d)
( cd "$tmp" && git init -q . && echo hi > README.md && git add -A \
  && git -c user.email=t@t -c user.name=t commit -qm init ) >/dev/null 2>&1
python3 tools/baseline-validate.py --target "$tmp" --fail-on never \
  --oscal-dir "$tmp/oscal" --out "$tmp/a.json" --report "$tmp/r.md" >/dev/null 2>&1 \
  && ok "bare repository" || bad "bare repository"
python3 tools/baseline-validate.py --target . --fail-on never \
  --oscal-dir "$tmp/self-oscal" --out "$tmp/self.json" --report "$tmp/self.md" >/dev/null 2>&1 \
  && ok "this repository" || bad "this repository"

step "5. artifacts conform to the artifact schema's required fields"
python3 - "$tmp/self.json" <<'PY' || fail=1
import json, sys
a = json.load(open(sys.argv[1])); schema = json.load(open("schema/artifact.schema.json"))
missing = [k for k in schema["required"] if k not in a]
print("  FAIL missing: " + str(missing) if missing else "  ok   all required fields present")
sys.exit(1 if missing else 0)
PY

step "6. OSCAL structural gate reports clean"
python3 - "$tmp/self.json" <<'PY' || fail=1
import json, sys
a = json.load(open(sys.argv[1])); p = a.get("oscal_package", {}).get("structural_problems", [])
print("\n".join("  FAIL " + x for x in p) if p else "  ok   no structural problems")
sys.exit(1 if p else 0)
PY

step "7. impact diff runs between two artifacts"
python3 tools/baseline-diff.py "$tmp/a.json" "$tmp/self.json" --out "$tmp/impact.md" >/dev/null 2>&1 \
  && ok "diff produced $(wc -l < "$tmp/impact.md" | tr -d ' ') lines" || bad "diff"

step "8. registry entries match their artifacts"
python3 - <<'PY' || fail=1
import json, hashlib, pathlib, sys
idx = pathlib.Path("registry/index.json")
if not idx.exists():
    print("  ok   no registry index"); sys.exit(0)
problems = []
for e in json.loads(idx.read_text())["entries"]:
    local = pathlib.Path("registry") / e["id"] / "artifact.json"
    if not local.exists():
        print(f"  --   {e['id']}: artifact hosted elsewhere, digest not checkable here"); continue
    digest = hashlib.sha256(local.read_bytes()).hexdigest()
    if digest != e["artifact_sha256"]:
        problems.append(f"{e['id']}: digest does not match {local}")
    a = json.loads(local.read_text())
    if a["baseline"]["tier"] != e["tier"]:
        problems.append(f"{e['id']}: tier disagrees with the artifact")
    if len(a["controls"]) != e["summary"]["controls"]:
        problems.append(f"{e['id']}: control count disagrees with the artifact")
print("\n".join("  FAIL " + p for p in problems) if problems else "  ok   registry entries agree with their artifacts")
sys.exit(1 if problems else 0)
PY

rm -rf "$tmp"
printf "\n%s\n" "$([ "$fail" -eq 0 ] && echo 'SELF-TEST PASSED' || echo 'SELF-TEST FAILED')"
exit "$fail"
