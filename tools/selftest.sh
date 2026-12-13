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
import json, os, sys
# os.walk, not glob: glob skips hidden folders, so .well-known/ was never parsed here.
files = [os.path.join(d, n) for d, dirs, names in os.walk(".")
         for n in names if n.endswith(".json") and "/.git/" not in d + "/"]
bad=[]
for f in files:
    try: json.load(open(f))
    except Exception as e: bad.append(f"{f}: {e}")
print("  ok   " + str(len(files)) + " JSON files parse, hidden folders included" if not bad else "\n".join("  FAIL "+b for b in bad))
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
# env -u: the workflow-only switch exists for the mutation runner; it must never shorten
# this gate, whatever the caller's environment says.
env -u SELFTEST_DEPLOY_ONLY python3 tools/selftest_deploy.py || fail=1
# The gate above is itself tested: each mutation breaks one protection in a scratch copy,
# and the gate must fail on every one. A gate nobody has tried to fool is a claim.
env -u SELFTEST_DEPLOY_ONLY python3 tools/selftest_mutations.py || fail=1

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
# deploy. This gate holds the line: fixture repositories that really deploy, and many more
# that only look as if they might. If a future change makes any near-miss pass, it fails.
python3 - <<'PY' || fail=1
import os, subprocess, sys, tempfile
home = os.getcwd()
REAL = open(os.path.join(home, ".github/workflows/deploy.yml"), encoding="utf-8").read()
cases = [
    # Positive controls — a gate that rejects everything proves nothing.
    ("this repository's real deploy.yml", 0, REAL),
    ("an lftp reverse mirror to ftp://", 0,
     'jobs:\n  d:\n    steps:\n      - run: |\n          lftp -c "\n            open ftp://h;\n            mirror --reverse ./site ./ ;\n          "\n'),
    ("an scp deploy", 0, "jobs:\n  d:\n    steps:\n      - run: scp -r site/ deploy@host:/var/www\n"),
    ("an lftp heredoc deploy", 0,
     "jobs:\n  d:\n    steps:\n      - run: |\n          lftp <<EOF\n          open ftp://h\n          mirror -R site ./\n          EOF\n"),
    ("a kubectl deploy whose condition follows run:", 0,
     "jobs:\n  d:\n    steps:\n      - run: kubectl apply -f k8s/\n        if: github.ref == 'refs/heads/main'\n"),
    # Near-misses. Each one passed in 0.7.3 or before (the first four are from 0.7.3's own
    # gate; the rest were found by the 0.7.4 independent review).
    ("lftp installed but never used", 2, "jobs:\n  d:\n    steps:\n      - run: sudo apt-get install -y lftp\n"),
    ("a mirror only in a comment", 2, "jobs:\n  d:\n    steps:\n      - run: lftp --version\n      # later: mirror --reverse ./site ./\n"),
    ("a workflow that only runs tests", 2, "jobs:\n  t:\n    steps:\n      - run: pytest\n"),
    ("the word mirror without lftp", 2, "jobs:\n  d:\n    steps:\n      - run: echo mirror --reverse\n"),
    ("a test workflow whose name mentions lftp mirror", 2,
     'name: "lftp mirror -R docs"\njobs:\n  t:\n    steps:\n      - run: pytest\n'),
    ("lftp and an echoed mirror in separate steps", 2,
     'jobs:\n  d:\n    steps:\n      - run: lftp --version\n      - run: echo "mirror --reverse ./site ftp://h/"\n'),
    ("a real lftp deploy in a job switched off", 2,
     'jobs:\n  d:\n    if: false\n    steps:\n      - run: |\n          lftp -c "open ftp://h; mirror --reverse ./site ./"\n'),
    ("an lftp dry run", 2,
     'jobs:\n  d:\n    steps:\n      - run: lftp -c "open ftp://h; mirror -R --dry-run ./site ./"\n'),
    ("an lftp mirror to a local file:// target", 2,
     'jobs:\n  d:\n    steps:\n      - run: lftp -c "open file:///tmp/x; mirror -R ./site ./"\n'),
    ("an scp deploy that is only a comment", 2,
     "jobs:\n  t:\n    steps:\n      - run: pytest\n      # TODO: scp the build somewhere\n"),
    # Found by the second 0.7.4 review: the first rewrite of the detector still passed these.
    ("an echoed kubectl apply", 2, 'jobs:\n  d:\n    steps:\n      - run: echo "TODO: kubectl apply -f k8s/"\n'),
    ("a step switched off by an if: written after run:", 2,
     'jobs:\n  d:\n    steps:\n      - run: lftp -c "open ftp://h; mirror -R ./site ./"\n        if: false\n'),
    ("a job switched off by an if: written after steps:", 2,
     "jobs:\n  d:\n    steps:\n      - run: kubectl apply -f k\n    if: false\n"),
    ("a quoted false condition", 2, 'jobs:\n  d:\n    steps:\n      - if: "false"\n        run: kubectl apply -f k\n'),
    ("an expression that is always false", 2,
     "jobs:\n  d:\n    steps:\n      - if: ${{ false && true }}\n        run: kubectl apply -f k\n"),
    ("kubectl apply --dry-run", 2, "jobs:\n  d:\n    steps:\n      - run: kubectl apply --dry-run=client -f k\n"),
    ("a deploy command inside a heredoc that is only data", 2,
     "jobs:\n  d:\n    steps:\n      - run: |\n          cat <<EOF > notes.txt\n          kubectl apply -f k\n          EOF\n"),
    ("a mirror in an inline comment", 2,
     "jobs:\n  d:\n    steps:\n      - run: lftp --version  # mirror -R ./site ftp://h/\n"),
    ("scp to this machine", 2, "jobs:\n  d:\n    steps:\n      - run: scp a localhost:/tmp\n"),
    ("an rsync dry run", 2, "jobs:\n  d:\n    steps:\n      - run: rsync -azn site/ deploy@h:/srv/\n"),
    # Found by the third review (the second of the fixes).
    ("a step switched off with a quoted key", 2,
     'jobs:\n  d:\n    steps:\n      - "if": false\n        run: rsync -az site/ deploy@h:/srv/\n'),
    ("a condition that is never true", 2, "jobs:\n  d:\n    steps:\n      - if: ${{ !true }}\n        run: kubectl apply -f k\n"),
    ("a deploy inside a shell if false", 2,
     "jobs:\n  d:\n    steps:\n      - run: |\n          if false; then\n            rsync -az site/ deploy@h:/srv/\n          fi\n"),
    ("a deploy after exit 0", 2,
     "jobs:\n  d:\n    steps:\n      - run: |\n          exit 0\n          rsync -az site/ deploy@h:/srv/\n"),
    ("a deploy in a function never called", 2,
     "jobs:\n  d:\n    steps:\n      - run: |\n          deploy() {\n            rsync -az site/ deploy@h:/srv/\n          }\n"),
    ("a deploy in a <<\\EOF heredoc", 2,
     "jobs:\n  d:\n    steps:\n      - run: |\n          cat <<\\EOF\n          kubectl apply -f k\n          EOF\n"),
    ("scp to 127.0.0.2", 2, "jobs:\n  d:\n    steps:\n      - run: scp a 127.0.0.2:/tmp\n"),
    # Found by the fourth review.
    ("a condition that compares constants", 2, "jobs:\n  d:\n    steps:\n      - if: 1 == 2\n        run: kubectl apply -f k\n"),
    ("a condition given by a YAML alias", 2, "jobs:\n  d:\n    steps:\n      - if: *off\n        run: kubectl apply -f k\n"),
    ("a deploy behind true ||", 2, "jobs:\n  d:\n    steps:\n      - run: true || rsync -az site/ deploy@h:/srv/\n"),
    ("a deploy behind false && and a line break", 2,
     "jobs:\n  d:\n    steps:\n      - run: |\n          false &&\n            rsync -az site/ deploy@h:/srv/\n"),
    ('a deploy in a <<"END-X" heredoc', 2,
     'jobs:\n  d:\n    steps:\n      - run: |\n          cat <<"END-X"\n          kubectl apply -f k\n          END-X\n'),
    ("a job that needs a switched-off job", 2,
     "jobs:\n  a:\n    if: false\n    steps:\n      - run: make\n  d:\n    needs: a\n    steps:\n      - run: kubectl apply -f k\n"),
    ("a workflow only pull requests can start", 2,
     "on: [pull_request]\njobs:\n  d:\n    steps:\n      - run: kubectl apply -f k\n"),
    ("rsync to [::1]", 2, "jobs:\n  d:\n    steps:\n      - run: rsync -az site/ 'd@[::1]:/srv/'\n"),
    ("a step run by python, not a shell", 2,
     "jobs:\n  d:\n    steps:\n      - shell: python\n        run: kubectl apply -f k\n"),
    ("a step whose workflow-wide shell is python", 2,
     "defaults:\n  run:\n    shell: python\njobs:\n  d:\n    steps:\n      - run: rsync -az site/ d@h:/srv/\n"),
    ("a workflow in a subfolder GitHub never runs", 2,
     "jobs:\n  d:\n    steps:\n      - run: kubectl apply -f k\n", "old/w.yml"),
]
problems = []
for label, expect, body, *where in cases:
    # Every fixture can be started by a push unless it says otherwise, so a near-miss is
    # inconclusive for the reason it names, not because nothing could start it.
    if not body.startswith("on:") and "\non:" not in body:
        body = "on: push\n" + body
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, ".github", "workflows", *(where[0] if where else "w.yml").split("/"))
        os.makedirs(os.path.dirname(path))
        open(path, "w").write(body)
        for cmd in (["git", "init", "-q"], ["git", "add", "-A"],
                    ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]):
            subprocess.run(cmd, cwd=d, check=True, capture_output=True)
        r = subprocess.run(["bash", os.path.join(home, "tools/checks/iac_present.sh")], cwd=d,
                           capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": home})
        if r.returncode != expect:
            problems.append(f"{label}: exit {r.returncode}, expected {expect}")
print("\n".join("  FAIL " + p for p in problems) if problems
      else f"  ok   passes on {sum(1 for c in cases if c[1]==0)} real deploys; inconclusive on {sum(1 for c in cases if c[1]==2)} near-misses")
sys.exit(1 if problems else 0)
PY

step "12. the secret checks catch planted secrets, and a search that cannot run is never a pass"
# Until 0.7.4 chk-no-secrets-in-repo passed whatever a repository held: its pattern begins
# with "-----", grep read it as an option and exited 2 on every file, and the error was
# discarded. Nothing tested it. This gate plants each shape in a scratch repository and
# requires a FAIL naming the file, with the value masked once the validator redacts the
# output; requires a PASS on clean repositories and published placeholders; and requires
# INCONCLUSIVE when git cannot search or list the files, or nothing is in scope.
# Fake credentials are assembled here at run time.
python3 - <<'PY' || fail=1
import importlib.util, os, shutil, subprocess, sys, tempfile
home = os.getcwd()
spec = importlib.util.spec_from_file_location("bv", os.path.join(home, "tools/baseline-validate.py"))
bv = importlib.util.module_from_spec(spec); spec.loader.exec_module(bv)
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
HUNTER = "Hunter2" + "Hunter2Hunter2"
SK = "sk-" + "a1B2c3D4" * 4
PROJ = "sk-proj-" + "a1B2c3D4" * 4
SVC = "sk-svcacct-" + "a1B2c3D4" * 4
ANT = "sk-ant-" + "a1B2c3D4" * 4
GOOG = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
PROVIDER = "a1B2c3D4" * 3
def pem(kind, block=""):
    return "-----BEGIN " + kind + "PRIVATE KEY" + block + "-----"
NS, AI = "no_secrets_in_repo", "ai_keys_not_in_source"
CLEAN = {"f.txt": "nothing to see\n"}
def deleted_from_work_tree(d):
    os.remove(os.path.join(d, "f.txt"))
def staged_only(d):
    open(os.path.join(d, "f.txt"), "w").write("k = " + AWS + "\n")
    subprocess.run(["git", "add", "f.txt"], cwd=d, check=True, capture_output=True)
    open(os.path.join(d, "f.txt"), "w").write("nothing to see\n")
# (check, label, files, setup, expected exit, secret that must not survive redaction)
cases = [
    (NS, "an AWS access key id", {"f.txt": "k = " + AWS + "\n"}, None, 1, AWS),
    (NS, "an RSA private key header", {"f.txt": pem("RSA ") + "\n"}, None, 1, pem("RSA ")),
    (NS, "a PKCS#8 private key header", {"f.txt": pem("") + "\n"}, None, 1, pem("")),
    (NS, "an encrypted private key header", {"f.txt": pem("ENCRYPTED ") + "\n"}, None, 1, pem("ENCRYPTED ")),
    (NS, "a PGP private key block", {"f.txt": pem("PGP ", " BLOCK") + "\n"}, None, 1, pem("PGP ", " BLOCK")),
    (NS, "a quoted password", {"f.txt": 'password = "' + HUNTER + '"\n'}, None, 1, HUNTER),
    (NS, "an upper-case prefixed name", {"f.txt": 'DB_PASSWORD="' + HUNTER + '"\n'}, None, 1, HUNTER),
    (NS, "a suffixed name with a colon", {"f.txt": 'secret_key: "' + HUNTER + '"\n'}, None, 1, HUNTER),
    (NS, "a real key on a line that also says EXAMPLE", {"f.txt": "k = " + AWS + "  # EXAMPLE\n"}, None, 1, AWS),
    (NS, "a real key in a file named EXAMPLE", {"EXAMPLE.txt": "k = " + AWS + "\n"}, None, 1, AWS),
    (NS, "a file name with a space", {"my notes.txt": "k = " + AWS + "\n"}, None, 1, AWS),
    (NS, "a non-ASCII file name", {"café.txt": "k = " + AWS + "\n"}, None, 1, AWS),
    (NS, "a key in a file deleted from the work tree", {"f.txt": "k = " + AWS + "\n"}, deleted_from_work_tree, 1, AWS),
    (NS, "a key staged while the work tree is clean", CLEAN, staged_only, 1, AWS),
    (NS, "AWS's published example key", {"f.txt": "k = AKIA" + "IOSFODNN7EXAMPLE\n"}, None, 0, None),
    (NS, "the validator's redaction of a key", {"f.txt": "<redacted private key>\n"}, None, 0, None),
    (NS, "a clean repository", CLEAN, None, 0, None),
    (AI, "an sk- key", {"f.txt": "k = " + SK + "\n"}, None, 1, SK),
    (AI, "an sk-proj- key", {"f.txt": "k = " + PROJ + "\n"}, None, 1, PROJ),
    (AI, "an sk-svcacct- key", {"f.txt": "k = " + SVC + "\n"}, None, 1, SVC),
    (AI, "an Anthropic key", {"f.txt": "k = " + ANT + "\n"}, None, 1, ANT),
    (AI, "a Google API key", {"f.txt": "k = " + GOOG + "\n"}, None, 1, GOOG),
    (AI, "a quoted provider key", {"f.txt": 'ANTHROPIC_API_KEY = "' + PROVIDER + '"\n'}, None, 1, PROVIDER),
    (AI, "a real key on a line that also says xxx", {"f.txt": "k = " + SK + "  # not xxx\n"}, None, 1, SK),
    (AI, "a key in a file deleted from the work tree", {"f.txt": SK + "\n"}, deleted_from_work_tree, 1, SK),
    (AI, "a redacted key", {"f.txt": "k = sk-<redacted>\n"}, None, 0, None),
    (AI, "words that contain sk-", {"f.txt": "risk-assessment-template-version-two\ntask-management-dashboard-v2\n"}, None, 0, None),
    (AI, "a clean repository", CLEAN, None, 0, None),
]
real_git = shutil.which("git")
shim = tempfile.mkdtemp()
with open(os.path.join(shim, "git"), "w") as fh:
    # Fails only "git grep"; every other git call still works.
    fh.write('#!/usr/bin/env bash\n[ "${1:-}" = grep ] && { echo "fatal: simulated failure" >&2; exit 128; }\nexec ' + real_git + ' "$@"\n')
os.chmod(os.path.join(shim, "git"), 0o755)
problems = []
def run(check, files, setup=None, path=None, commit=True):
    with tempfile.TemporaryDirectory() as d:
        for name, body in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, name)) or d, exist_ok=True)
            open(os.path.join(d, name), "w").write(body)
        subprocess.run(["git", "init", "-q"], cwd=d, check=True, capture_output=True)
        if commit:
            for cmd in (["git", "add", "-A"],
                        ["git", "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "x"]):
                subprocess.run(cmd, cwd=d, check=True, capture_output=True)
        if setup: setup(d)
        env = {**os.environ, "BASELINE_HOME": home}
        if path: env["PATH"] = path + os.pathsep + env["PATH"]
        return subprocess.run(["bash", os.path.join(home, "tools/checks", check + ".sh")], cwd=d,
                              capture_output=True, text=True, env=env)
for check, label, files, setup, expect, secret in cases:
    r = run(check, files, setup)
    if r.returncode != expect:
        problems.append(f"{check}: {label}: exit {r.returncode}, expected {expect}")
        continue
    if expect == 1:
        if not any(name in r.stdout for name in files):
            problems.append(f"{check}: {label}: the finding does not name the file")
        if secret in bv.redact(r.stdout):
            problems.append(f"{check}: {label}: the value survives the validator's redaction")
def corrupt_index(d):
    open(os.path.join(d, ".git", "index"), "wb").write(b"not an index")
leak = {"f.txt": "k = " + AWS + "\n" + SK + "\n"}
for check in (NS, AI):
    for label, files, kw in (
            ("git cannot search", leak, {"path": shim}),
            ("git cannot list the files", leak, {"setup": corrupt_index}),
            ("there are no tracked files", {}, {"commit": False}),
            ("every tracked file is skipped by rule", {"attestations/a.json": "k = " + AWS + "\n" + SK + "\n"}, {})):
        r = run(check, files, **kw)
        if r.returncode != 2:
            problems.append(f"{check}: {label}: exit {r.returncode}, expected 2 (inconclusive)")
caught = sum(1 for c in cases if c[4] == 1)
print("\n".join("  FAIL " + p for p in problems) if problems
      else f"  ok   {caught} planted secrets caught, named and masked; placeholders and clean "
           f"repositories pass; inconclusive when git cannot search or list, or nothing is in scope")
sys.exit(1 if problems else 0)
PY

rm -rf "$tmp"
printf "\n%s\n" "$([ "$fail" -eq 0 ] && echo 'SELF-TEST PASSED' || echo 'SELF-TEST FAILED')"
exit "$fail"
