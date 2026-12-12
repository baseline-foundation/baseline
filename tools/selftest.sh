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

step "3. check scripts parse, run without the executable bit, and claim no not-applicable"
# Deliberately NOT testing for +x. A copy of Baseline that arrived as a zip, or through a
# filesystem that drops permission bits, has no executable bit on anything — and a check
# that cannot be executed returns inconclusive, so every deterministic result would
# quietly disappear while the run still looked clean. Every check command invokes the
# interpreter explicitly instead, which is what this gate enforces.
for f in tools/checks/*.sh; do
  bash -n "$f" 2>/dev/null || bad "$f has a syntax error"
  # Only a justified entry in baseline-scope.json makes a control not applicable. A check
  # sees an absence of files, which is indistinguishable from a system it cannot read.
  grep -qE '(^|[^0-9])exit 3( |$)' "$f" && bad "$f exits 3 (not-applicable); a check cannot scope a control out"
done
python3 - <<'PY' || fail=1
import glob, json, sys
problems = []
for p in sorted(glob.glob("checks/chk-*.json")):
    d = json.load(open(p))
    cmd = (d.get("run") or {}).get("command")
    if not cmd:
        continue
    if cmd.lstrip().startswith('"$BASELINE_HOME'):
        problems.append(f"{d['id']} runs a script directly; it must invoke the "
                        f"interpreter (bash \"$BASELINE_HOME/...\") so a copy without "
                        f"the executable bit still works")
print("\n".join("  FAIL " + p for p in problems) if problems
      else "  ok   every check command invokes its interpreter explicitly")
sys.exit(1 if problems else 0)
PY
[ "$fail" -eq 0 ] && ok "$(ls tools/checks/*.sh | wc -l | tr -d ' ') check scripts"

step "3.1 version strings agree"
python3 - <<'PY' || fail=1
import json, pathlib, re, sys
problems = []
version = pathlib.Path("VERSION").read_text().strip()
changelog = pathlib.Path("CHANGELOG.md").read_text()
m = re.search(r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]", changelog, re.M)
latest = m.group(1) if m else None
if latest != version:
    problems.append(f"VERSION is {version} but the newest CHANGELOG entry is {latest}")
wk = json.loads(pathlib.Path(".well-known/baseline.json").read_text())
cw = json.loads(pathlib.Path("catalog/crosswalk.json").read_text())
if wk.get("crosswalk_version") != cw.get("crosswalk_version"):
    problems.append(f".well-known says crosswalk {wk.get('crosswalk_version')}, "
                    f"crosswalk.json says {cw.get('crosswalk_version')}")
index = pathlib.Path("index.html").read_text()
for label, value in (("Protocol", wk.get("protocol_version")),
                     ("Crosswalk", cw.get("crosswalk_version"))):
    if value and value not in index:
        problems.append(f"index.html does not mention {label} {value}")
print("\n".join("  FAIL " + p for p in problems) if problems
      else f"  ok   release {version}, protocol {wk.get('protocol_version')}, "
           f"crosswalk {cw.get('crosswalk_version')} agree everywhere")
sys.exit(1 if problems else 0)
PY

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

step "8. deviations never produce a satisfied control"
python3 tools/selftest_deviations.py || fail=1

step "8.1 the diff tool handles every status the validator can emit"
python3 - "$tmp" <<'PY' || fail=1
import importlib.util, json, sys, pathlib
tmp = pathlib.Path(sys.argv[1])

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

bd = load("bd", "tools/baseline-diff.py")
bv = load("bv", "tools/baseline-validate.py")

missing = [d for d in bv.DETAIL_SEVERITY if d not in bd.SEVERITY_ORDER]
problems = [f"baseline-diff.py does not know status {d!r}" for d in missing]

# Every pair must be comparable without raising, including a status from a newer validator.
base = json.loads((tmp / "self.json").read_text())
for detail in bv.DETAIL_SEVERITY + ["some-future-status"]:
    before = json.loads(json.dumps(base))
    after = json.loads(json.dumps(base))
    for c in after["controls"]:
        c["status_detail"] = detail
    for std in after["standards"].values():
        for ref in std["references"].values():
            ref["status_detail"] = detail
    try:
        bd.render(bd.diff(before, after))
    except Exception as exc:
        problems.append(f"diff raised {type(exc).__name__} on status {detail!r}: {exc}")

print("\n".join("  FAIL " + p for p in problems) if problems
      else f"  ok   diff handles all {len(bv.DETAIL_SEVERITY)} statuses and an unknown one")
sys.exit(1 if problems else 0)
PY

step "9. the deploy gates actually work"
python3 tools/selftest_deploy.py || fail=1

step "10. registry entries match their artifacts"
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

step "11. chk-iac-present passes on a real deploy and on nothing less"
# The check was once widened to improve this project's own score and passed on web
# server rules. It now recognises an lftp reverse mirror as a deploy, because that is a
# deploy. This gate holds the line: five fixture repositories, one that deploys and four
# that only look as if they might. If a future change makes any of the four pass, it fails.
python3 - <<'PY' || fail=1
import os, subprocess, sys, tempfile
home = os.getcwd()
cases = [
    ("an lftp reverse mirror", 0,
     'jobs:\n  d:\n    steps:\n      - run: |\n          lftp -c "\n            open ftp://h;\n            mirror --reverse ./site ./ ;\n          "\n'),
    ("lftp installed but never used", 2, "jobs:\n  d:\n    steps:\n      - run: sudo apt-get install -y lftp\n"),
    ("a mirror only in a comment", 2, "jobs:\n  d:\n    steps:\n      - run: lftp --version\n      # later: mirror --reverse ./site ./\n"),
    ("a workflow that only runs tests", 2, "jobs:\n  t:\n    steps:\n      - run: pytest\n"),
    ("the word mirror without lftp", 2, "jobs:\n  d:\n    steps:\n      - run: echo mirror --reverse\n"),
]
problems = []
for label, expect, body in cases:
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, ".github", "workflows"))
        open(os.path.join(d, ".github", "workflows", "w.yml"), "w").write(body)
        for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                    ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]):
            subprocess.run(cmd, cwd=d, check=True, capture_output=True)
        r = subprocess.run(["bash", os.path.join(home, "tools/checks/iac_present.sh")], cwd=d,
                           capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": home})
        if r.returncode != expect:
            problems.append(f"{label}: exit {r.returncode}, expected {expect}")
print("\n".join("  FAIL " + p for p in problems) if problems
      else "  ok   passes on a real deploy; inconclusive on four near-misses")
sys.exit(1 if problems else 0)
PY

rm -rf "$tmp"
printf "\n%s\n" "$([ "$fail" -eq 0 ] && echo 'SELF-TEST PASSED' || echo 'SELF-TEST FAILED')"
exit "$fail"
