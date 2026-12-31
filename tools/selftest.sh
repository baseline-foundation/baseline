#!/usr/bin/env bash
# Baseline self-test. Everything CI runs, runnable locally in one command.
#   bash tools/selftest.sh
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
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
if wk.get("release") != version:
    problems.append(f".well-known says release {wk.get('release')}, VERSION says {version}")
vv = re.search(r'^VALIDATOR_VERSION = "([^"]+)"', pathlib.Path("tools/baseline-validate.py").read_text(), re.M)
if not vv or wk.get("validator_version") != vv.group(1):
    problems.append(f".well-known says validator {wk.get('validator_version')}, "
                    f"the validator says {vv.group(1) if vv else 'nothing'}")
up = json.loads(pathlib.Path("catalog/upstream.json").read_text()).get("verification", {})
if wk.get("last_verified") != up.get("last_verified"):
    problems.append(f".well-known last_verified {wk.get('last_verified')} is not the upstream "
                    f"verification date in catalog/upstream.json ({up.get('last_verified')})")
index = pathlib.Path("index.html").read_text()
for label, value in (("Protocol", wk.get("protocol_version")),
                     ("Crosswalk", cw.get("crosswalk_version"))):
    if value and value not in index:
        problems.append(f"index.html does not mention {label} {value}")
print("\n".join("  FAIL " + p for p in problems) if problems
      else f"  ok   release {version}, protocol {wk.get('protocol_version')}, "
           f"crosswalk {cw.get('crosswalk_version')}, validator {wk.get('validator_version')} agree everywhere")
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
# Until 0.7.4 chk-no-secrets-in-repo passed whatever a repository held, and four reviews
# found more ways both secret checks could pass without looking. This gate plants each
# shape in scratch repositories — in nested, hidden, test and config paths, in JSON, YAML
# and .env forms, behind repository settings meant to hide it — and requires a FAIL naming
# the file without printing the value. It requires a PASS, with exact counts, on clean
# repositories, published placeholders and a corpus of ordinary code that looks a little
# like credentials; and INCONCLUSIVE whenever the check could not read what it claims to.
# Fake credentials are assembled here at run time.
python3 - <<'PY' || fail=1
import importlib.util, os, re, shutil, subprocess, sys, tempfile
home = os.getcwd()
spec = importlib.util.spec_from_file_location("bv", os.path.join(home, "tools/baseline-validate.py"))
bv = importlib.util.module_from_spec(spec); spec.loader.exec_module(bv)
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
PW = "Hunter2" + "Hunter2Hunter2"
HEX = "a8f5f167" + "f44f4964e6c998dee827110c"
TOK = "x9FqL2mN" + "8pR4tV6wQ1"
GH = "ghp_" + "a1B2c3D4" * 5
SLACK = "xoxb-" + "1234567890-" * 3
STRIPE = "sk_live_" + "a1B2c3D4" * 3
SK = "sk-" + "a1B2c3D4" * 4
PROJ = "sk-proj-" + "a1B2c3D4" * 4
SVC = "sk-svcacct-" + "a1B2c3D4" * 4
ANT = "sk-ant-" + "a1B2c3D4" * 4
GOOG = "AIza" + "SyA1234567890abcdefghijklmnopqrstuv"
PROV = "a1B2c3D4" * 3
def pem(kind, block=""):
    return "-----BEGIN " + kind + "PRIVATE KEY" + block + "-----"
NS, AI = "no_secrets_in_repo", "ai_keys_not_in_source"
CLEAN = {"README.md": "nothing to see\n"}
FALSE_ALARMS = "\n".join([
    "token_type = 'invalid-obs-local-part'",
    'tokenizer_name = "bert-base-uncased-v2"',
    'secret_name: "prod-db-credentials"',
    'password_reset_path = "/account/password-reset"',
    'TOKEN_ENDPOINT = "oauth2-token-endpoint"',
    "password: not-configured-yet",
    "GITHUB_TOKEN=unavailable",
    "token = request.headers.get('x-token')",
    "private_key: Ed25519PrivateKey | Ed448PrivateKey",
    "'encryption_file_password': 'encryptionFilePassword',",
    "token: ${{ secrets.GITHUB_TOKEN }}",
    'password = os.environ["DB_PASSWORD"]',
    "see /sk-learn-compatible-estimators and risk-assessment-template-version-two",
    "<redacted private key> and sk-<redacted>",
    "k = AKIA" + "IOSFODNN7EXAMPLE",
    'password = f"{FAKE_PASSWORD}"',
    "pk-reference-architecture-document-v2",
    "    'github token' => '/gh[pousr]_[A-Za-z0-9]{30,}/',",
    "api_token = r'^gh[pousr]_[A-Za-z0-9]{36}$'",
    # 0.8.1: hash fingerprints with a length, used to confirm a secret is set (adopter report)
    "$want = ['ANTHROPIC_API_KEY' => '" + "805309a500" + "/108', 'CRON_SECRET' => '" + "dcd844fd76" + "/32'];",
]) + "\n"
# A web page whose inline script assigns a counter to a variable named token: a statement,
# not a credential. Markup outside the script still counts (see the cases below).
PAGE = "<p>status</p>\n<script>\n  const token = ++requestCounter;\n  let secret = nextId(); var password = a || b;\n</script>\n<p>done</p>\n"

def git(d, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *args], cwd=d,
                   check=True, capture_output=True)
def deleted(d): os.remove(os.path.join(d, "f.txt"))
def staged_only(d):
    p = os.path.join(d, "README.md")
    open(p, "w").write("k = " + AWS + "\n"); git(d, "add", "README.md")
    open(p, "w").write("nothing to see\n")
def attributes(d):
    open(os.path.join(d, ".gitattributes"), "w").write("* binary\n*.txt -diff -text\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "attrs")
def colour(d):
    git(d, "config", "color.ui", "always"); git(d, "config", "color.grep", "always")
def conflict(d):
    p = os.path.join(d, "f.txt")
    git(d, "checkout", "-qb", "other"); open(p, "w").write("k = " + AWS + "\n" + SK + "\n")
    git(d, "commit", "-qam", "b"); git(d, "checkout", "-q", "-")
    open(p, "w").write("something else\n"); git(d, "commit", "-qam", "c")
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", "merge", "-q", "other"],
                   cwd=d, capture_output=True)
def replaced(d):
    clean = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=d, input=b"nothing\n",
                           capture_output=True).stdout.decode().strip()
    bad = subprocess.run(["git", "rev-parse", ":f.txt"], cwd=d, capture_output=True, text=True).stdout.strip()
    git(d, "replace", bad, clean)
def big(d):
    open(os.path.join(d, "big.txt"), "w").write(("filler line\n" * 120000) + "k = " + AWS + "\n")
    git(d, "add", "-A"); git(d, "commit", "-qm", "big")
def utf16be(d):
    open(os.path.join(d, "u.txt"), "wb").write(b"\xfe\xff" + ("k = " + AWS + "\n").encode("utf-16-be"))
    git(d, "add", "-A"); git(d, "commit", "-qm", "u")
def utf32(d):
    open(os.path.join(d, "u.txt"), "wb").write(("k = " + AWS + "\n").encode("utf-32"))
    git(d, "add", "-A"); git(d, "commit", "-qm", "u")
def utf16(d):
    open(os.path.join(d, "u.txt"), "wb").write(("k = " + AWS + "\n" + SK + "\n").encode("utf-16"))
    git(d, "add", "-A"); git(d, "commit", "-qm", "u")

# (check, label, files, setup, expected exit, secret that must never be printed, cwd subdir)
cases = [
    (NS, "an AWS key in src/app.py", {"src/app.py": "k = '" + AWS + "'\n"}, None, 1, AWS, None),
    (NS, "an RSA private key header", {"keys/id.txt": pem("RSA ") + "\n"}, None, 1, None, None),
    (NS, "a PKCS#8 private key header", {"f.txt": pem("") + "\n"}, None, 1, None, None),
    (NS, "an encrypted private key header", {"f.txt": pem("ENCRYPTED ") + "\n"}, None, 1, None, None),
    (NS, "a PGP private key block", {"f.txt": pem("PGP ", " BLOCK") + "\n"}, None, 1, None, None),
    (NS, "a lower-case private key header", {"f.txt": pem("rsa ").lower() + "\n"}, None, 1, None, None),
    (NS, "a quoted password in config/settings.py", {"config/settings.py": 'password = "' + PW + '"\n'}, None, 1, PW, None),
    (NS, "an upper-case name in config/.env", {"config/.env": 'DB_PASSWORD="' + PW + '"\n'}, None, 1, PW, None),
    (NS, "an unquoted .env value", {"config/.env": "API_KEY=" + HEX + "\n"}, None, 1, HEX, None),
    # 0.8.1: the fingerprint excuse is narrow. Longer than 16 hex characters, or anything
    # after the length, is still a credential.
    (NS, "a long hex value shaped like a fingerprint", {"f.php": "$k = ['CRON_SECRET' => '" + HEX + "/32'];\n"}, None, 1, HEX, None),
    (NS, "a fingerprint with a suffix", {"f.php": "$k = ['API_TOKEN' => '" + "805309a500" + "/108x9'];\n"}, None, 1, "805309a500", None),
    (NS, "a YAML secret in a/b/c.yml", {"a/b/c.yml": "client_secret: " + TOK + "\n"}, None, 1, TOK, None),
    (NS, "a JSON password in a/b/c.json", {"a/b/c.json": '{"password": "' + PW + '"}\n'}, None, 1, PW, None),
    (NS, "a GitHub token in a dotfile", {".hidden/rc": "GH_TOKEN=" + GH + "\n"}, None, 1, GH, None),
    (NS, "a Slack token in tests/", {"tests/test_x.py": "t = '" + SLACK + "'\n"}, None, 1, SLACK, None),
    (NS, "a Stripe key", {"f.txt": "k = " + STRIPE + "\n"}, None, 1, STRIPE, None),
    (NS, "an AI key (the general check finds these too)", {"f.txt": "k = " + PROJ + "\n"}, None, 1, PROJ, None),
    (NS, "a real key on a line that also says EXAMPLE", {"f.txt": "k = " + AWS + "  # EXAMPLE\n"}, None, 1, AWS, None),
    (NS, "a real value under a name that says EXAMPLE", {"f.txt": 'EXAMPLE_TOKEN = "' + TOK + '"\n'}, None, 1, TOK, None),
    (NS, "a real key in a file named EXAMPLE", {"EXAMPLE.txt": "k = " + AWS + "\n"}, None, 1, AWS, None),
    (NS, "a file name with a space", {"my notes.txt": "k = " + AWS + "\n"}, None, 1, AWS, None),
    (NS, "a non-ASCII file name", {"café.txt": "k = " + AWS + "\n"}, None, 1, AWS, None),
    (NS, "a UTF-16 file", CLEAN, utf16, 1, AWS, None),
    (NS, "a key in a file deleted from the work tree", {"f.txt": "k = " + AWS + "\n"}, deleted, 1, AWS, None),
    (NS, "a key staged while the work tree is clean", CLEAN, staged_only, 1, AWS, None),
    (NS, "a key behind .gitattributes marking everything binary", {"f.txt": "k = " + AWS + "\n"}, attributes, 1, AWS, None),
    (NS, "a key with git colour forced on", {"f.txt": "k = " + AWS + "\n"}, colour, 1, AWS, None),
    (NS, "a key at the top, run from a subdirectory", {"f.txt": "k = " + AWS + "\n", "sub/x.md": "x\n"}, None, 1, AWS, "sub"),
    (NS, "a key on line 7, after a form feed", {"f.txt": "a\n\x0cb\n\x0bc\nd\ne\nf\nk = " + AWS + "\n"}, None, 1, AWS, None),
    (NS, "a key past 8 KB", {"f.txt": "x" * 9000 + "\nk = " + AWS + "\n"}, None, 1, AWS, None),
    (NS, "a key at the end of a 1.4 MB file", CLEAN, big, 1, AWS, None),
    (NS, "a key hidden by git replace", {"f.txt": "k = " + AWS + "\n"}, replaced, 1, AWS, None),
    (NS, "a big-endian UTF-16 file", CLEAN, utf16be, 1, AWS, None),
    (NS, "a UTF-32 file", CLEAN, utf32, 1, AWS, None),
    (NS, "an ASIA temporary key id", {"f.txt": "k = ASIA" + "ABCDEFGHIJKLMNOP\n"}, None, 1, None, None),
    (NS, "an OPENSSH private key header", {"f.txt": pem("OPENSSH ") + "\n"}, None, 1, None, None),
    (NS, "an EC private key header", {"f.txt": pem("EC ") + "\n"}, None, 1, None, None),
    (NS, "a fine-grained GitHub token", {"f.txt": "t = github_pat_" + "a1B2c3D4_" * 6 + "\n"}, None, 1, None, None),
    (NS, "a Slack user token", {"f.txt": "t = xoxp-" + "1234567890-" * 3 + "\n"}, None, 1, None, None),
    (NS, "a single-quoted password", {"s.py": "password = '" + PW + "'\n"}, None, 1, PW, None),
    (NS, "a backtick-quoted password", {"s.js": "const password = `" + PW + "`\n"}, None, 1, PW, None),
    (NS, "a capitalised bare value in .env", {".env": "DB_PASSWORD=" + "Summer2024" + "Winter\n"}, None, 1, "Summer2024Winter", None),
    (NS, "a quoted value that starts with $", {"s.py": 'password = "$uper' + 'S3cretPa55"\n'}, None, 1, "S3cretPa55", None),
    (NS, "a UUID secret", {"s.py": 'client_secret = "a8f5f167-f44f-' + '4964-e6c9-98dee827110c"\n'}, None, 1, "98dee827110c", None),
    (NS, "a pwd, a passphrase and credentials", {"c.ini": "db_pwd = " + TOK + "\npassphrase = " + TOK + "\ncredentials = " + TOK + "\n"}, None, 1, TOK, None),
    (NS, "an INI value before a comment", {"c.ini": "password = " + PW + " ; rotated\n"}, None, 1, PW, None),
    (NS, "ordinary code that looks a little like credentials", {"src/code.py": FALSE_ALARMS}, None, 0, None, None),
    (NS, "detection patterns in a PHP rules file", {"rules.php": FALSE_ALARMS}, None, 0, None, None),
    (NS, "a base64 secret that begins and ends with /", {"s.py": "password = '/Q2hhbmdlTWUx" + "+YWJjZGVm/'\n"}, None, 1, "Q2hhbmdlTWUx", None),
    (NS, "a value wrapped in slashes, with no pattern syntax", {"s.py": "password = '/Hunter+" + "Summer+Winter/'\n"}, None, 1, "Summer+Winter", None),
    (NS, "a word password with one pattern-like piece", {"s.py": 'password = "Summer{2024}' + 'Winter"\n'}, None, 1, "{2024}Winter", None),
    (NS, "a password with one pattern-like piece", {"s.py": "password = 'Pa55{2024}" + "Winter9x'\n"}, None, 1, "2024}Winter9x", None),
    (NS, "inline script in a web page", {"site/page.html": PAGE}, None, 0, None, None),
    (NS, "a quoted token in a page's script", {"page.html": "<script>\nconst token = '" + TOK + "';\n</script>\n"}, None, 1, TOK, None),
    (NS, "a token in a one-line script element", {"page.htm": "<script>var token = '" + TOK + "';</script>\n"}, None, 1, TOK, None),
    (NS, "an unquoted value in a page, after a script closes", {"page.html": PAGE + "<pre>\nDB_PASSWORD=" + PW + "\n</pre>\n"}, None, 1, PW, None),
    (NS, "upper-case script tags, a spaced close tag and XHTML", {"a.xhtml": "<SCRIPT>\n  const token = ++requestCounter;\n</script >\n", "b.htm": PAGE}, None, 0, None, None),
    (NS, "a value after a commented-out script tag", {"page.html": "<!--\n<script src='old.js'>\n-->\n<pre>\nDB_PASSWORD=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a value after a self-closing script tag", {"page.xhtml": "<script src='app.js'/>\nDB_PASSWORD=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a value in a script that is data, not JavaScript", {"page.html": "<script type='text/plain'>\nAPI_TOKEN=" + PW + "\n</script>\n"}, None, 1, PW, None),
    (NS, "a value after a script on the same line", {"page.html": "<script>a()</script> api_token=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a value after a close tag split across lines", {"page.html": "<script>\nx()\n</script\n>\nDB_PASSWORD=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a value after a script tag inside a textarea", {"page.html": "<textarea>\n<script>\n</textarea>\nDB_PASSWORD=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a value inside a custom element named script-", {"page.html": "<script-runner>\nDB_PASSWORD=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a JavaScript type with a charset, and indented tags", {"page.html": "  <script type='text/javascript; charset=utf-8'>\n  const token = ++request" + "Counter;\n  </script>\n"}, None, 0, None, None),
    (NS, "a value after an open tag split across lines", {"page.html": "<script\ntype='application/json'>\nDB_PASSWORD=" + PW + "\n</script>\n"}, None, 1, PW, None),
    (NS, "a template script with > in an earlier attribute", {"page.html": "<script data-x=\"a>b\" type=\"text/template\">\nDB_PASSWORD=" + PW + "\n</script>\n"}, None, 1, PW, None),
    (NS, "a template script with a data-type attribute first", {"page.html": "<script data-type=\"\" type=\"text/template\">\nDB_PASSWORD=" + PW + "\n</script>\n"}, None, 1, PW, None),
    (NS, "a value after a script tag inside an attribute", {"page.html": "<div title=\"<script>\">x</div>\n<p>\nDB_PASSWORD=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a value after a script tag inside a style block", {"page.html": "<style>/* <script> */</style>\nDB_PASSWORD=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a value after an unfinished script tag", {"page.html": "<p>Add a <script\nDB_PASSWORD=" + PW + "\n"}, None, 1, PW, None),
    (NS, "a password that contains pattern syntax", {"app.env": 'admin_password: "C0rrect.Horse.+' + 'B4ttery[xyz]"\n'}, None, 1, "B4ttery[xyz]", None),
    (NS, "a clean repository", CLEAN, None, 0, None, None),
    (AI, "an sk- key", {"f.txt": "k = " + SK + "\n"}, None, 1, SK, None),
    (AI, "an sk-proj- key in src/", {"src/ai.py": "k = '" + PROJ + "'\n"}, None, 1, PROJ, None),
    (AI, "an sk-svcacct- key", {"f.txt": "k = " + SVC + "\n"}, None, 1, SVC, None),
    (AI, "an Anthropic key in config/.env", {"config/.env": "K=" + ANT + "\n"}, None, 1, ANT, None),
    (AI, "a Google API key", {"f.txt": "k = " + GOOG + "\n"}, None, 1, GOOG, None),
    (AI, "a quoted GROQ_API_KEY", {"f.txt": 'GROQ_API_KEY = "' + PROV + '"\n'}, None, 1, PROV, None),
    (AI, "a lower-case openai_api_key in JSON", {"a/b.json": '{"openai_api_key": "' + PROV + '"}\n'}, None, 1, PROV, None),
    (AI, "a real key on a line that also says xxx", {"f.txt": "k = " + SK + "  # not xxx\n"}, None, 1, SK, None),
    (AI, "a key in a file deleted from the work tree", {"f.txt": SK + "\n"}, deleted, 1, SK, None),
    (AI, "an OpenRouter key with a lower-case body", {"f.txt": "k = sk-or-v1-" + HEX * 2 + "\n"}, None, 1, HEX, None),
    (AI, "a GEMINI_API_KEY", {"c.env": "GEMINI_API_KEY=" + PROV + "\n"}, None, 1, PROV, None),
    (AI, "a camelCase AI name", {"s.ts": 'const openAiApiKey = "' + PROV + '"\n'}, None, 1, PROV, None),
    (AI, "an AWS key is not an AI key", {"f.txt": "k = " + AWS + "\n"}, None, 0, None, None),
    (AI, "ordinary code that looks a little like credentials", {"src/code.py": FALSE_ALARMS}, None, 0, None, None),
    (AI, "a clean repository", CLEAN, None, 0, None, None),
]
real_git = shutil.which("git")
def shim_failing(sub):
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "git"), "w") as fh:
        fh.write('#!/usr/bin/env bash\nfor a in "$@"; do [ "$a" = "' + sub + '" ] && { echo "fatal: simulated failure" >&2; exit 128; }; done\nexec ' + real_git + ' "$@"\n')
    os.chmod(os.path.join(d, "git"), 0o755)
    return d
problems = []
def run(check, files, setup=None, path=None, commit=True, sub=None):
    with tempfile.TemporaryDirectory() as d:
        for name, body in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
            open(os.path.join(d, name), "w").write(body)
        git(d, "init", "-q")
        if commit and files:
            git(d, "add", "-A"); git(d, "commit", "-qm", "x")
        if setup: setup(d)
        env = {**os.environ, "BASELINE_HOME": home}
        if path: env["PATH"] = path + os.pathsep + env["PATH"]
        return subprocess.run(["bash", os.path.join(home, "tools/checks", check + ".sh")],
                              cwd=os.path.join(d, sub) if sub else d,
                              capture_output=True, text=True, env=env)
for check, label, files, setup, expect, secret, sub in cases:
    r = run(check, files, setup, sub=sub)
    if r.returncode != expect:
        problems.append(f"{check}: {label}: exit {r.returncode}, expected {expect}: {r.stdout.strip()[-160:]}")
        continue
    if expect == 1:
        if not re.search(r"^[^\n]+:[0-9]+: ", r.stdout, re.M):
            problems.append(f"{check}: {label}: the finding does not name the file and line")
        if secret and any(secret[i:i + 8] in r.stdout for i in range(len(secret) - 7)):
            problems.append(f"{check}: {label}: more than four characters of the value are printed")
    if label.startswith("a key on line 7") and ":7:" not in r.stdout:
        problems.append(f"{check}: {label}: wrong line number: {r.stdout.strip()[:80]}")
# Reports: the validator masks with the same rules, keeps surrounding text, leaves prose.
for line, must_go, must_stay in (
        ("DB_PASSWORD=" + "Hunter2Hunter2X", "Hunter2Hunter2X", "DB_PASSWORD="),
        ("token=" + TOK + " expires=3600", TOK, "expires=3600"),
        ('OPENAI_API_KEY = "' + PROJ + '" # tail text', PROJ[3:], '" # tail text'),
        ("PASSWORD: " + TOK + " (rotated)", TOK, "(rotated)"),
        ("k = " + pem("rsa ").lower(), "begin rsa", "k = "),
        ("password: not-configured-yet", None, "password: not-configured-yet"),
        ("docs/token:handling.md", None, "docs/token:handling.md"),
        ("uses sk-learn-compatible-estimators", None, "sk-learn-compatible-estimators")):
    got = bv.redact(line)
    if must_go and must_go.lower() in got.lower():
        problems.append(f"redaction left a value in: {got}")
    if must_stay not in got:
        problems.append(f"redaction damaged the text: {line!r} -> {got!r}")
# Exact counts: three text files, one binary, one skipped by rule.
counted = {"a.md": "x\n", "b/c.py": "y = 1\n", ".d": "z\n", "attestations/e.json": "{}\n"}
def add_binary(d):
    open(os.path.join(d, "img.bin"), "wb").write(b"\x89PNG\x00\x00" + b"\x01" * 64)
    git(d, "add", "-A"); git(d, "commit", "-qm", "bin")
r = run(NS, counted, add_binary)
if "in 3 tracked file(s) searched; 1 binary, 0 empty, 1 skipped by rule" not in r.stdout:
    problems.append(f"{NS}: counts: {r.stdout.strip()}")
def corrupt_index(d):
    open(os.path.join(d, ".git", "index"), "wb").write(b"not an index")
def only_binary(d):
    for n in os.listdir(d):
        if n != ".git": os.remove(os.path.join(d, n))
    open(os.path.join(d, "img.bin"), "wb").write(b"\x00" * 64 + ("k = " + AWS).encode())
    git(d, "add", "-A"); git(d, "commit", "-qm", "b")
def lose_object(d):
    sha = subprocess.run(["git", "rev-parse", ":f.txt"], cwd=d, capture_output=True, text=True).stdout.strip()
    os.remove(os.path.join(d, ".git", "objects", sha[:2], sha[2:]))
leak = {"f.txt": "k = " + AWS + "\n" + SK + "\n"}
for check in (NS, AI):
    for label, files, kw in (
            ("git cannot read the file contents", leak, {"path": shim_failing("cat-file")}),
            ("git cannot list the files", leak, {"path": shim_failing("ls-files")}),
            ("the index is corrupt", leak, {"setup": corrupt_index}),
            ("there are no tracked files", {}, {"commit": False}),
            ("every tracked file is skipped by rule", {"attestations/a.json": "k = " + AWS + "\n" + SK + "\n"}, {}),
            ("every tracked file is binary", leak, {"setup": only_binary}),
            ("a merge conflict beside a clean file", {"f.txt": "base\n", "ok.md": "fine\n"}, {"setup": conflict}),
            ("one stored file cannot be read", {"f.txt": "k = " + AWS + "\n", "ok.md": "fine\n"}, {"setup": lose_object})):
        r = run(check, files, **kw)
        if r.returncode != 2:
            problems.append(f"{check}: {label}: exit {r.returncode}, expected 2 (inconclusive): {r.stdout.strip()[-120:]}")
caught = sum(1 for c in cases if c[4] == 1)
print("\n".join("  FAIL " + p for p in problems) if problems
      else f"  ok   {caught} planted secrets caught, named, never printed; ordinary code, placeholders "
           f"and clean repositories pass with exact counts; inconclusive whenever git cannot be read, "
           f"nothing is in scope, or a merge is unresolved")
sys.exit(1 if problems else 0)
PY

# Gate 12 is itself tested: each mutation breaks one protection in the secret scanner, in a
# scratch copy, and the gate must fail on every one.
python3 tools/selftest_secret_mutations.py || fail=1

step "13. a search that fails is never read as nothing found, and file names keep their spaces"
# Until 0.7.5 the other source-reading checks ran `grep ... -- $files 2>/dev/null || true`:
# a grep that could not read a file returned nothing, which read as "nothing found", and
# the unquoted list split "my app.py" into "my" and "app.py". Each check here is run twice
# on a repository that should pass or fail cleanly, with spaces in the file names: once
# normally, and once with a grep that fails whenever it is asked to read a file (filtering
# text still works). The second run must be inconclusive, or keep its answer and say the
# search failed where the search only lists things for the reader.
#
# The AI fixtures are assembled at run time. Written out here, they would make this
# repository look like an AI system to its own checks (the 0.7.5 review found exactly that).
python3 - <<'PY' || fail=1
import json, os, subprocess, tempfile, shutil
home = os.getcwd()
real_grep = shutil.which("grep")
shim = tempfile.mkdtemp()
with open(os.path.join(shim, "grep"), "w") as fh:
    fh.write('#!/usr/bin/env bash\nfor a in "$@"; do [ -f "$a" ] && { echo "grep: $a: simulated read error" >&2; exit 2; }; done\n'
             'exec ' + real_grep + ' "$@"\n')
os.chmod(os.path.join(shim, "grep"), 0o755)
AI_SRC = "im" + "port open" + "ai\nclient = open" + "ai.Open" + "AI()\n"
AI_APP = {"my app.py": AI_SRC}
INVENTORY = {"AI docs/ai-inventory.json": json.dumps({"systems": [{"name": "triage", "owner": "Ops lead", "purpose": "route mail"}]}) + "\n"}
REGISTRY = {"ml config/model-registry.json": json.dumps({"models": [{
    "name": "triage", "model_id": "m-1", "version": "2026-11-02", "evaluation": "evals/t.jsonl",
    "approved_by": "Ops lead", "approved_on": "2026-11-04"}]}) + "\n"}
INCON = "INCONCLUSIVE"
# (check script, files, exit when grep works, exit with failing grep, text that run must show)
cases = [
    # Audit logging reads its files itself (tools/checks/infra_scan.py), not through grep, so a failing grep
    # leaves its answer unchanged; a file it cannot read is inconclusive there.
    ("audit_logging_configured", {"logging/audit config.yaml": "fields: [actor, action, timestamp]\n"}, 0, 0, "PASS"),
    ("authorization_enforced", {"policies/auth z.rego": "package authz\ndeny[msg] { true }\n"}, 0, 0, "could not be listed"),
    ("dependency_scan", {"site/index page.html": "<p>no third-party code</p>\n"}, 0, 2, INCON),
    ("encryption_at_rest", {"infra/main store.tf": 'resource "aws_s3_bucket" "b" {}\nsse_algorithm = "aws:kms"\n'}, 0, 2, INCON),
    ("least_functionality", {"infra/net work.tf": 'resource "aws_security_group" "g" {}\n'}, 0, 2, INCON),
    ("ai_inventory_present", AI_APP, 1, 2, INCON),
    ("ai_inventory_present", {**AI_APP, **INVENTORY}, 0, 2, INCON),
    ("model_registry_versioned", AI_APP, 1, 2, INCON),
    ("model_registry_versioned", {**AI_APP, **REGISTRY}, 0, 2, INCON),
    ("prompts_version_controlled", AI_APP, 1, 2, INCON),
    ("audit_logging_configured", {"logging/café audit.yaml": "fields: [actor, action, timestamp]\n"}, 0, 0, "PASS"),
    # 0.25.0: false passes the independent review reproduced, each now decided correctly.
    ("encryption_at_rest", {"infra/a b.tf": 'resource "aws_s3_bucket" "logs" {\n  kms_key_id = "k"\n}\n'
                            'resource "aws_db_instance" "patients" {\n  engine = "postgres"\n}\n'}, 1, 2, INCON),
    ("least_functionality", {"infra/s g.tf": 'resource "aws_security_group" "g" {\n  ingress {\n    from_port = 22\n'
                             '    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"] # temporary\n  }\n}\n'}, 1, 2, INCON),
    ("least_functionality", {"infra/w eb.tf": 'resource "aws_security_group" "w" {\n  ingress {\n    from_port = 443\n'
                             '    to_port = 443\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'}, 0, 2, INCON),
    ("audit_logging_configured", {"CHANGELOG.md": "actor action timestamp\n"}, 1, 1, "no logging or audit configuration"),
    ("audit_logging_configured", {"logging/a.yaml": "actor: x\n", "logging/b.yaml": "action at timestamp\n"}, 1, 1,
     "not all evidenced"),
    ("authorization_enforced", {"policies/settings.yaml": "name: x\nrules: []\n"}, 2, 2, INCON),
    ("data_provenance_recorded", {"constraints.txt": "x<2\n"}, 2, 2, INCON),
    # 0.26.0: a people-training record is not a model's training data, and a real one still counts.
    ("data_provenance_recorded", {"checks/chk-security-training.json": "{}\n", "docs/awareness_training.md": "x\n"}, 2, 2, INCON),
    ("data_provenance_recorded", {"data/train.csv": "a,b\n", "docs/security-training.md": "x\n"}, 1, 1,
     "no provenance record"),
    ("data_provenance_recorded", {"data/phishing_training.csv": "a,b\n"}, 1, 1, "no provenance record"),
    ("data_provenance_recorded", {"privacy-training-data/train.csv": "a,b\n"}, 1, 1, "no provenance record"),
    # 0.35.0: a log of who was trained, as a document; as data it still counts.
    ("data_provenance_recorded", {"evidence/training-records.md": "x\n"}, 2, 2, INCON),
    ("data_provenance_recorded", {"evidence/training-records.json": "[]\n"}, 1, 1, "training-records.json"),
    ("data_provenance_recorded", {"data/training-records.md": "x\n"}, 1, 1, "no provenance record"),
    ("data_provenance_recorded", {"models/training-log.md": "x\n"}, 1, 1, "no provenance record"),
    ("data_provenance_recorded", {"training/training-log.md": "x\n"}, 1, 1, "no provenance record"),
    ("data_provenance_recorded", {"ml/fine-tune/training-plan.md": "x\n"}, 1, 1, "no provenance record"),
    # 0.25.0, after its own review: the cases that still fooled the first fixes.
    ("encryption_at_rest", {"infra/s3 enc.tf": 'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
                            'resource "aws_s3_bucket_server_side_encryption_configuration" "e" {\n  bucket = aws_s3_bucket.b.id\n}\n'
                            'resource "aws_db_instance" "d" {\n  storage_encrypted = true\n}\n'}, 0, 2, INCON),
    ("encryption_at_rest", {"infra/pi kms.tf": 'resource "aws_db_instance" "d" {\n  performance_insights_kms_key_id = "k"\n'
                            '  /* storage_encrypted = true */\n  tags = { encrypted = "true" }\n}\noutput "kms_key_id" { value = "x" }\n'},
     1, 2, INCON),
    ("encryption_at_rest", {"cloudformation/t pl.yaml": "Resources:\n  Db:\n    Properties:\n      Engine: postgres\n"
                            "    Type: AWS::RDS::DBInstance\n  Db2:\n    Properties:\n      StorageEncrypted: true\n"
                            "    Type: AWS::RDS::DBInstance\n"}, 1, 2, INCON),
    ("encryption_at_rest", {"k8s/p vc.yaml": "apiVersion: v1\nkind: PersistentVolumeClaim\nmetadata: {name: x}\n"}, 2, 2, INCON),
    ("least_functionality", {"infra/e gress.tf": 'resource "aws_security_group_rule" "o" {\n  type = "egress"\n'
                             '  from_port = 0\n  to_port = 0\n  protocol = "-1"\n  cidr_blocks = ["0.0.0.0/0"]\n}\n'}, 0, 2, INCON),
    ("least_functionality", {"infra/r ange.tf": 'resource "aws_security_group" "s" {\n  ingress {\n    from_port = 80\n'
                             '    to_port = 443\n    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'}, 1, 2, INCON),
    ("least_functionality", {"infra/d yn.tf": 'resource "aws_security_group" "s" {\n  ingress {\n    from_port = 443\n'
                             '    to_port = 443\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n  dynamic "ingress" {\n    for_each = [22]\n'
                             '    content {\n      cidr_blocks = ["0.0.0.0/0"]\n    }\n  }\n}\n'}, 1, 2, INCON),
    ("least_functionality", {"infra/v6.tf": 'resource "aws_security_group" "s" {\n  ingress {\n    from_port = 22\n'
                             '    to_port = 22\n    ipv6_cidr_blocks = ["::/0"] # ssh\n  }\n}\n'}, 1, 2, INCON),
    ("audit_logging_configured", {"pkg/audit.go": "type Event struct { Actor string; Action string; Time time.Time }\n"}, 0, 0,
     "PASS"),
    ("audit_logging_configured", {"docs/logs/READ ME.md": "We do not log the actor, action or time.\n"}, 1, 1,
     "no logging or audit configuration"),
    ("authorization_enforced", {"policies/life cycle.yaml": "# see resourcePolicy at api.cerbos.dev\nexpire_days: 30\n"},
     2, 2, INCON),
    ("authorization_enforced", {"auth/mo del.conf": "[request_definition]\nr = sub, obj, act\n[policy_definition]\n"
                                "p = sub, obj, act\n[matchers]\nm = r.sub == p.sub\n"}, 0, 0, "could not be listed"),
    ("ai_inventory_present", {"requirements.txt": "oll" + "ama==0.3\n"}, 1, 2, INCON),
    ("ai_inventory_present", {"models/m.onnx": "x"}, 1, 2, INCON),
]
problems = []
def run(check, files, path=None, remove=()):
    with tempfile.TemporaryDirectory() as d:
        for name, body in files.items():
            os.makedirs(os.path.dirname(os.path.join(d, name)), exist_ok=True)
            open(os.path.join(d, name), "w").write(body)
        for a in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "x"]):
            subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d,
                           check=True, capture_output=True)
        for name in remove:
            os.remove(os.path.join(d, name))
        env = {**os.environ, "BASELINE_HOME": home}
        if path:
            env["PATH"] = path + os.pathsep + env["PATH"]
        return subprocess.run(["bash", os.path.join(home, "tools/checks", check + ".sh")],
                              cwd=d, capture_output=True, text=True, env=env)
for check, files, expect, expect_shim, shows in cases:
    label = f"{check} ({', '.join(sorted(files))})"
    r = run(check, files)
    if r.returncode != expect:
        problems.append(f"{label}: exit {r.returncode}, expected {expect}: {r.stdout.strip()[-160:]}")
    r = run(check, files, shim)
    if r.returncode != expect_shim or shows not in r.stdout or \
            (expect_shim == 2 and not r.stdout.lstrip().startswith(INCON)):
        problems.append(f"{label}: with a failing grep, exit {r.returncode} (expected {expect_shim}, "
                        f"saying {shows!r}): {r.stdout.strip()[-160:]}")
# A tracked file deleted from the work tree is still searched, as staged in the index.
r = run("least_functionality", {"infra/main.tf": 'cidr_blocks = ["0.0.0.0/0"]\n', "infra/b.tf": "x = 1\n"},
        remove=["infra/main.tf"])
if r.returncode != 1 or "infra/main.tf" not in r.stdout:
    problems.append(f"least_functionality: a world-open rule in a file deleted from the work tree "
                    f"was not found: exit {r.returncode}: {r.stdout.strip()[-160:]}")
shutil.rmtree(shim)
# This repository must not look like an AI system to its own checks, read as they read it: the
# toolkit's own discovery files (which list every AI library name) dropped first.
r = subprocess.run(["bash", "-c", '. tools/checks/_lib.sh; baseline_uses_ai "$(baseline_drop_toolkit_copies "$(git ls-files)")"'],
                   capture_output=True, text=True, env={**os.environ, "BASELINE_HOME": home})
if r.returncode != 0 or r.stdout.strip():
    problems.append("this repository's own files look like AI client code to baseline_uses_ai: "
                    + (r.stdout.strip() or f"exit {r.returncode}"))
# Nor may its own test data trip its own secret checks: fixtures are assembled at run time.
for chk in ("no_secrets_in_repo", "ai_keys_not_in_source"):
    r = subprocess.run(["bash", os.path.join(home, "tools/checks", chk + ".sh")], capture_output=True,
                       text=True, env={**os.environ, "BASELINE_HOME": home})
    if r.returncode != 0:
        problems.append(f"{chk} does not pass on this repository: {r.stdout.strip()[-200:]}")
print("\n".join("  FAIL " + p for p in problems) if problems
      else f"  ok   {len(cases)} source-reading cases answer correctly with spaces and non-ASCII "
           f"letters in file names, and are inconclusive when a search fails; a file deleted from "
           f"the work tree is still searched; this repository's own files pass the secret checks and do "
           f"not look like an AI system")
raise SystemExit(1 if problems else 0)
PY

step "14. evidence is dated, the 0.8.0 checks decide as defined, attestations say who and what they replace"
python3 tools/selftest_evidence.py || fail=1

step "15. check scripts read their tools' output whole (fixed in 0.8.2, found by ShellCheck)"
python3 tools/selftest_checks.py || fail=1

step "16. the site restores from its backup with no network (BL-CP-01)"
python3 tools/selftest_restore.py || fail=1

step "17. security events are assessed and closed by a human, on evidence (BL-IR-02, Protocol 3.9)"
python3 tools/selftest_events.py || fail=1

step "18. policy coverage, the security plan, the assessment record, and every framework requirement placed"
python3 tools/selftest_batch1.py || fail=1

step "19. discovery reads the system safely, and every framework requirement is decided as applying, not, or a question (Protocol 3.10)"
python3 tools/applicability.py --check || fail=1
python3 tools/selftest_discovery.py || fail=1

step "20. the 22 security settings checks need a complete, attested record, and read infrastructure code too"
python3 tools/selftest_settings.py || fail=1

step "21. the Registry keeps organizations confidential: sealed entries open only with their ID, and only a count is public"
python3 tools/selftest_registry.py || fail=1

step "22. auditor outputs say what the record says (ISO 27001, ISO 42001 and ISO 9001, SOC 2, HIPAA, SP 800-53, SP 800-171, AI RMF)"
python3 tools/selftest_auditor.py || fail=1

step "23. the management-system register and the ISO 9001 evidence map keep to their rules"
python3 tools/selftest_management.py || fail=1

step "24. the one-page coverage summary says exactly what the catalog says"
python3 tools/coverage_page.py --check || fail=1

step "25. the readable pages say what their Markdown says, and no document can inject markup"
python3 tools/selftest_docs.py || fail=1

step "26. the site's security headers allow exactly the inline scripts the pages ship"
python3 tools/csp.py --check || fail=1
# A changed inline script must fail the check until tools/csp.py runs again.
csp_tmp=$(mktemp -d)
cp .htaccess "$csp_tmp/htaccess" && cp index.html "$csp_tmp/index.html"
sed -i 's#</script>#/* changed */</script>#' index.html
if python3 tools/csp.py --check >/dev/null; then echo "  FAIL a changed inline script still passes the header check"; fail=1
else echo "  ok   a changed inline script fails the header check until the headers are written again"; fi
cp "$csp_tmp/index.html" index.html && cp "$csp_tmp/htaccess" .htaccess && rm -rf "$csp_tmp"

step "27. the nonpublic-words scan finds a planted term, never prints it, and never passes with no terms"
np_root=$PWD
np_tmp=$(mktemp -d)
( cd "$np_tmp" && /usr/bin/git init -q && echo "written by Zephyrine Quillfeather" > note.md && /usr/bin/git add note.md )
np_out=$(cd "$np_tmp" && BASELINE_NONPUBLIC_TERMS="zephyrine quillfeather" python3 "$np_root/tools/nonpublic_scan.py"); np_rc=$?
if [ "$np_rc" = 1 ] && ! grep -qi "zephyrine" <<< "$np_out"; then echo "  ok   a planted term fails the scan, and the term is not printed"
else echo "  FAIL a planted term: exit $np_rc, or the term was printed"; fail=1; fi
( cd "$np_tmp" && echo x > "notes-zephyrine.md" && /usr/bin/git add . )
np_out=$(cd "$np_tmp" && BASELINE_NONPUBLIC_TERMS="zephyrine" python3 "$np_root/tools/nonpublic_scan.py"); np_rc=$?
if [ "$np_rc" = 1 ] && ! grep -qi "zephyrine" <<< "$np_out"; then echo "  ok   a term in a file name fails the scan, and neither the term nor that name is printed"
else echo "  FAIL a term in a file name: exit $np_rc, or the term was printed"; fail=1; fi
( cd "$np_tmp" && /usr/bin/git rm -q --cached "notes-zephyrine.md" && rm -f notes-zephyrine.md && echo "a variable in the library" > word.md && /usr/bin/git add word.md && /usr/bin/git rm -q --cached note.md )
(cd "$np_tmp" && BASELINE_NONPUBLIC_TERMS="ari" python3 "$np_root/tools/nonpublic_scan.py" >/dev/null); np_rc=$?
if [ "$np_rc" = 0 ]; then echo "  ok   a short term matches whole words only, not inside 'variable'"; else echo "  FAIL a short term matched inside a word: exit $np_rc"; fail=1; fi
(cd "$np_tmp" && python3 "$np_root/tools/nonpublic_scan.py" >/dev/null); np_rc=$?
if [ "$np_rc" = 2 ]; then echo "  ok   no terms given is 'not checked', not a pass"; else echo "  FAIL no terms given: exit $np_rc, expected 2"; fail=1; fi
(cd "$np_tmp" && BASELINE_NONPUBLIC_TERMS="absentword" python3 "$np_root/tools/nonpublic_scan.py" >/dev/null); np_rc=$?
if [ "$np_rc" = 0 ]; then echo "  ok   a clean tree passes"; else echo "  FAIL a clean tree: exit $np_rc"; fail=1; fi
rm -rf "$np_tmp"

step "28. the next-five planner ranks by requirements gained, names real templates, and decides nothing"
python3 - <<'PY' || fail=1
import json, os, subprocess, sys
bad = 0
def ok(m): print("  ok   " + m)
def no(m):
    global bad; bad = 1; print("  FAIL " + m)
run = lambda *a: subprocess.run([sys.executable, "tools/baseline_next.py", *a], capture_output=True, text=True)
j = json.loads(run("examples/example-artifact.json", "--format", "json").stdout)
nx = j["next"]
(ok if len(nx) == 5 else no)(f"five controls suggested ({len(nx)})")
ratio = [r["gain"] / r["effort"] for r in nx]
(ok if ratio == sorted(ratio, reverse=True) else no)("ranked by requirements gained for each answer or fix needed")
(ok if all(r["checks"] for r in nx) else no)("each suggestion names the checks it still needs")
idx = json.load(open("templates/remediation/index.json"))["checks"]
missing = [v for v in idx.values() if not os.path.isfile(v)]
(ok if not missing else no)(f"every template the planner names exists ({len(idx)} checks mapped)")
unknown = [k for k in idx if not os.path.isfile(f"checks/{k}.json")]
(ok if not unknown else no)("every mapped check is in the registry" + (f": not {unknown}" if unknown else ""))
a = run("examples/example-artifact.json").stdout
(ok if a == run("examples/example-artifact.json").stdout else no)("the same record gives the same plan")
(ok if "may not approve or attest" in a else no)("the plan says a person approves and attests, and an AI may only draft")
# The planner counts met requirements exactly as the dashboard does.
sys.path.insert(0, "tools")
import baseline_dashboard
rec = json.load(open("examples/example-artifact.json"))
stds, _ = baseline_dashboard.summarize(rec)[:2]
(ok if j["met_now"] == sum(s_["met"] for s_ in stds) and j["applies"] == sum(s_["applies"] for s_ in stds) else no)(
    "the planner's met and apply counts equal the dashboard's")
# A gain is real: marking the top control satisfied in the record raises the met count by that much.
import copy
sys.path.insert(0, "tools"); import baseline_next
top = nx[0]
rec2 = copy.deepcopy(rec)
for f in rec2["applicability"]["frameworks"].values():
    for x in f.get("detail", []):
        for c in x.get("controls", []):
            if c.get("id") == top["control"]:
                c["status"] = "satisfied"
for c in rec2["controls"]:
    if c["id"] == top["control"]:
        c["status_detail"] = "satisfied"
stds2, _ = baseline_dashboard.summarize(rec2)[:2]
(ok if sum(s_["met"] for s_ in stds2) - j["met_now"] == top["gain"] else no)(
    f"the top suggestion's gain ({top['gain']}) is what the dashboard shows once it passes")
# A record with no applicability still reads, and a malformed one is refused, not guessed.
import tempfile
t = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False); t.write('{"controls": "x"}'); t.close()
r = run(t.name); os.unlink(t.name)
(ok if r.returncode == 1 else no)("a record it cannot read is refused (exit 1), not guessed")
sys.exit(bad)
PY

step "29. the settings questionnaire lists every setting, and its record holds only what a person answered"
python3 - <<'PY' || fail=1
import csv, io, json, subprocess, sys, tempfile, os
bad = 0
def ok(m): print("  ok   " + m)
def no(m):
    global bad; bad = 1; print("  FAIL " + m)
q = subprocess.run([sys.executable, "tools/settings_sheet.py", "questions", "--scope", "examples/baseline-scope.example.json"],
                   capture_output=True, text=True, check=True).stdout
rows = list(csv.DictReader(io.StringIO(q)))
n = len(json.load(open("catalog/settings.json"))["settings"])
(ok if len(rows) == n else no)(f"one row for each of the {n} settings ({len(rows)})")
rows[0]["answer"], rows[0]["where"] = "yes", "a console"
t = tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, newline="")
w = csv.DictWriter(t, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows); t.close()
r = subprocess.run([sys.executable, "tools/settings_sheet.py", "record", t.name, "--role", "maintainer"],
                   capture_output=True, text=True, check=True)
os.unlink(t.name)
rec = json.loads(r.stdout)
(ok if list(rec["settings"]) == [rows[0]["setting"]] else no)("only the answered setting is in the record; nothing is filled in for the person")
e = rec["settings"][rows[0]["setting"]]
(ok if e["checked_by"] == {"kind": "human", "role": "maintainer"} and e["where"] == "a console" else no)("each entry names where it is set and who checked it")
sys.exit(bad)
PY

step "30. the dashboard page is reproducible from its record, makes no network call, and carries the auditor reports of that same record"
dash_tmp=$(mktemp -d)
python3 tools/baseline_dashboard.py examples/example-artifact.json "$dash_tmp/d.html" --target . \
    --management-register examples/management-system.example.json >/dev/null || fail=1
if cmp -s "$dash_tmp/d.html" examples/example-dashboard.html; then echo "  ok   examples/example-dashboard.html is what the tool writes from the example record"
else echo "  FAIL examples/example-dashboard.html differs from what the tool writes; run it again"; fail=1; fi
DASH="$dash_tmp/d.html" python3 - <<'PY' || fail=1
import html, os, re, sys
page = open(os.environ["DASH"], encoding="utf-8").read()
outside = re.sub(r"<template\b.*?</template>", "", page, flags=re.S)
inside = "".join(re.findall(r"<template\b.*?</template>", page, flags=re.S))
bad = 0
if re.search(r"""(?:href|action|src|srcset|data|poster)\s*=\s*["']?\s*(?:https?:)?//|<link |src=|url\(|@import|fetch\(|XMLHttpRequest|sendBeacon|WebSocket|EventSource|import\(""", outside):
    print("  FAIL the dashboard page loads or links something from elsewhere"); bad = 1
else:
    print("  ok   the dashboard page loads nothing from anywhere")
if re.search(r"<script|<img|<link|<iframe|src=|url\(|<a\b|@import", inside, re.I):
    print("  FAIL an auditor report in the page loads, runs or links something"); bad = 1
else:
    print("  ok   the auditor reports in the page load, run and link nothing")
seen = 0
for m in re.finditer(r'<template id="rm-([a-z0-9_]+)"><pre>(.*?)</pre></template>', page, re.S):
    name = re.search(r'<template id="rh-%s" data-name="([^"]+)"' % m.group(1), page).group(1)
    if html.unescape(m.group(2)) != open(f"examples/{name}.md", encoding="utf-8").read():
        print(f"  FAIL the {m.group(1)} report in the page is not what the validator wrote from the same record"); bad = 1
    seen += 1
if seen != 7 or "No report for HIPAA Security Rule" not in page:
    print(f"  FAIL expected seven reports and HIPAA named as not applying; found {seen}"); bad = 1
else:
    print("  ok   each of the 7 reports in the page is exactly what the validator wrote from the same record, and the standard that does not apply is named")
sys.exit(bad)
PY
python3 - <<'PY' || fail=1
import json, sys
sys.path.insert(0, "tools")
import baseline_dashboard as b
rec = json.load(open("examples/example-artifact.json", encoding="utf-8"))
_, ctl = b.summarize(rec)
bad = [r["id"] for r in ctl if len(r["reqs"]) != r["serves"]]
page = b.page(rec)
if bad:
    print("  FAIL these controls' requirement lists do not match their counts: " + ", ".join(bad)); sys.exit(1)
if page.count('class="reqs"') != len(ctl):
    print("  FAIL not every control has a requirement list on the page"); sys.exit(1)
print(f"  ok   each control's requirement list holds exactly the {sum(r['serves'] for r in ctl)} requirements its counts say")
# Every control that does not pass says why for each of its open checks, and nothing for a control that passes.
import re
checks = {k["id"]: k for k in rec["checks"]}
missing, extra = [], []
for c in rec["controls"]:
    row = re.search(r'<tr class="reqs" id="r-%s" hidden><td colspan="7">(.*?)</td></tr>' % re.escape(c["id"]), page, re.S).group(1)
    open_checks = [k for k in c.get("checks", []) if k in checks and checks[k]["status"] not in ("pass", "not-applicable")]
    if c["status_detail"] in ("satisfied", "not-applicable") or not open_checks:
        if "Why it does not pass" in row:
            extra.append(c["id"])
        continue
    for k in open_checks:
        if f'<span class="rid">{k}</span>' not in row or "<b>Why:</b>" not in row or "<b>To fix:</b>" not in row:
            missing.append(f"{c['id']}/{k}")
if missing or extra:
    print("  FAIL fix lists wrong; missing: " + ", ".join(missing[:8]) + "; on passing controls: " + ", ".join(extra[:8])); sys.exit(1)
print("  ok   every control that does not pass says, for each open check, why it is open and what would close it")
# Every passing check says what it rests on: the script's result, or a person's answer with each piece it cites.
import copy, html
r2 = copy.deepcopy(rec)
k2 = next(k for k in r2["checks"] if k["status"] == "pass")
k2["evidence"] = [{"type": "command-output", "stdout": "SKIP"},
                  {"type": "attestation", "answer": "yes", "attester_kind": "human", "scope_note": "only <half> of it", "cites": [{"artifact": "EV-009"}, {"description": "a <b>cited</b> record", "location": "docs/x.md"}],
                   "artifacts": [{"artifact": "EV-009", "kind": "screenshot", "shows": "the settings <page>", "expires": "2027-01-01", "state": "changed"}]}]
p2 = b.page(r2)
c2 = {k["id"]: k for k in r2["checks"]}
lost = []
for c in r2["controls"]:
    row = re.search(r'<tr class="reqs" id="r-%s" hidden><td colspan="7">(.*?)</td></tr>' % re.escape(c["id"]), p2, re.S).group(1)
    rests = row.split("What it rests on", 1)[1].split("Requirements it serves", 1)[0] if "What it rests on" in row else ""
    lost += [f"{c['id']}/{k}" for k in c.get("checks", []) if c2.get(k, {}).get("status") == "pass" and f'<span class="rid">{k}</span>' not in rests]
if lost:
    print("  FAIL passing checks that do not say what they rest on: " + ", ".join(lost[:8])); sys.exit(1)
for want in ("Evidence EV-009:", html.escape("the settings <page>"), html.escape("a <b>cited</b> record"), "changed since it was added", "Answered: yes.", html.escape("only <half> of it"), "A script tried this first"):
    if want not in p2:
        print(f"  FAIL a passing check's evidence is not shown: {want}"); sys.exit(1)
print("  ok   every passing check says what it rests on, and shows each piece of evidence its answer cites and whether it still matches")
PY
rm -rf "$dash_tmp"

step "32. the account watch notices an account nobody approved, a merge by the build account, and an unused account (BL-AC-01)"
python3 tools/selftest_accounts.py || fail=1

step "33. the advisory watch finds what touches the Foundation in CISA's catalog, and never passes on one it could not read (BL-SI-01)"
python3 tools/selftest_advisories.py || fail=1

step "34. a client's security overview names no other client, counts what is open, and is refused when it would be wrong"
python3 tools/selftest_clients.py || fail=1

step "35. the AWS reader only reads, names nothing in what is committed, and catches a record AWS contradicts"
python3 tools/selftest_aws.py || fail=1

step "36. the host's files are only what was published, and the job that looks only reads"
python3 tools/selftest_host.py || fail=1

step "31. the evidence locker holds an answer to the exact pieces it cites (Protocol 3.12)"
if out=$(python3 tools/selftest_locker.py 2>&1); then echo "  $out"; else while IFS= read -r line; do echo "  $line"; done <<<"$out"; echo "  FAIL gate 31"; fail=1; fi

rm -rf "$tmp"
printf "\n%s\n" "$([ "$fail" -eq 0 ] && echo 'SELF-TEST PASSED' || echo 'SELF-TEST FAILED')"
exit "$fail"
