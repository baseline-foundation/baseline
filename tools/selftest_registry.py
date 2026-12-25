#!/usr/bin/env python3
"""Self-test gate 21: the Registry keeps organizations confidential (registry 0.3.0).

An organization's entry is sealed with keys derived from a private registry ID and published
as an opaque, fixed-size blob; only the count is public. This gate makes entries with
tools/registry_entry.py and checks that nothing readable leaks into what is written (no ID,
no name, no result, no digest), that the seal opens only with its ID and only unaltered, that
the browser code (registry/lookup.js, run under Node) opens exactly what Python sealed, that
publishing keeps the count honest, and that the committed store is well formed. Then it breaks
the tool and the browser code in scratch copies, and the checks must notice.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node")
problems: list[str] = []
count = 0


def ok(label, cond, detail=""):
    global count
    count += 1
    if not cond:
        problems.append(label + (f"\n        {detail}" if detail else ""))


def load_tool(home: str):
    spec = importlib.util.spec_from_file_location("registry_entry_" + str(abs(hash(home))),
                                                  os.path.join(home, "tools", "registry_entry.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_tool(home: str, cwd: str, *args, env_extra=None):
    env = {k: v for k, v in os.environ.items() if k != "CI"}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, os.path.join(home, "tools", "registry_entry.py"), *args], cwd=cwd,
                          capture_output=True, text=True, env=env, timeout=60, stdin=subprocess.DEVNULL)


def node_open(lookup_js: str, rid: str, store: dict):
    """What registry/lookup.js makes of the ID and store, run under Node: (ok, entry or error)."""
    script = ("const api = require(process.argv[1]);"
              "const input = JSON.parse(require('fs').readFileSync(0, 'utf8'));"
              "api.lookup(globalThis.crypto.subtle, input.id, input.store)"
              ".then(e => console.log(JSON.stringify({ok: true, entry: e})))"
              ".catch(e => console.log(JSON.stringify({ok: false, error: String(e.message || e)})));")
    r = subprocess.run([NODE, "-e", script, lookup_js], input=json.dumps({"id": rid, "store": store}),
                       capture_output=True, text=True, timeout=60)
    try:
        out = json.loads(r.stdout)
    except ValueError:
        return False, r.stderr[-300:]
    return out["ok"], out.get("entry", out.get("error"))


def scratch_registry() -> str:
    d = tempfile.mkdtemp(prefix="bl-gate21-")
    reg = os.path.join(d, "registry")
    os.makedirs(reg)
    idx = json.load(open(os.path.join(HOME, "registry", "index.json")))
    idx["systems_registered"] = len(idx.get("entries", []))
    json.dump(idx, open(os.path.join(reg, "index.json"), "w"), indent=2)
    return reg


def make(home: str, artifact: str, *extra, env_extra=None):
    """Seal an entry in a fresh folder; returns (rc, ID, written file text, folder)."""
    cwd = tempfile.mkdtemp(prefix="bl-gate21-cwd-")
    r = run_tool(home, cwd, artifact, "--unlisted", *extra, env_extra=env_extra)
    m = re.search(r"Registry ID: (blr-u-[0-9a-f]{32})", r.stderr)
    path = os.path.join(cwd, "baseline-registry-entry.json")
    return r.returncode, (m.group(1) if m else ""), (open(path).read() if os.path.exists(path) else ""), cwd


T = load_tool(HOME)

# --- the committed registry -----------------------------------------------------------------------
store = json.load(open(os.path.join(HOME, "registry", "unlisted.json")))
idx = json.load(open(os.path.join(HOME, "registry", "index.json")))
ok("the committed store is a sealed store, every entry well formed",
   store.get("format") == T.FORMAT and isinstance(store.get("entries"), dict) and all(
       re.fullmatch(r"[0-9a-f]{64}", n) and not T.blob_problem(b) for n, b in store["entries"].items()))
ok("the public count is the listed entries plus the sealed ones",
   idx.get("systems_registered") == len(idx.get("entries", [])) + len(store.get("entries", {})))
ok("the index carries nothing about sealed entries but the count",
   not any(k in idx for k in ("unlisted",)) and all("id" in e and not str(e["id"]).startswith("blr-u-")
                                                  for e in idx.get("entries", [])))
page = open(os.path.join(HOME, "registry", "index.html")).read()
js = open(os.path.join(HOME, "registry", "lookup.js")).read()
ok("the page opens entries with lookup.js, which fetches the whole store and nothing else",
   '<script src="/registry/lookup.js"></script>' in page and "fetch('/registry/unlisted.json'" in js
   and js.count("fetch(") == 1 and "unlisted/'" not in js)
ok("the ID input is never part of a form submission", re.search(r'<input[^>]*id="rid"[^>]*>', page) is not None
   and 'name=' not in re.search(r'<input[^>]*id="rid"[^>]*>', page).group(0))

# --- sealing ---------------------------------------------------------------------------------------
ART = os.path.join(HOME, "examples", "example-artifact.json")
art = json.load(open(ART))
digest = hashlib.sha256(open(ART, "rb").read()).hexdigest()
rc, rid, text, cwd = make(HOME, ART)
ok("the tool seals an entry into ./baseline-registry-entry.json and shows an ID", rc == 0 and rid and text)
sub = json.loads(text) if text else {}
if sub:
    blob = sub["sealed"]
    ok("the file is a well-formed sealed entry under the name derived from the ID",
       sub.get("format") == T.FORMAT and sub.get("name") == T.entry_name(rid) and not T.blob_problem(blob))
    ok("the ID appears nowhere in what is written", rid not in text and rid[6:] not in text)
    names = [art["subject"].get("name", ""), art["subject"].get("boundary", ""), *art["standards"].keys()]
    ok("nothing readable leaks: no name, framework, result or digest",
       digest not in text and not any(n and len(n) > 3 and n in text for n in names)
       and "satisfied" not in text and "run_on" not in text)
    opened = T.unseal(rid, blob)
    ok("the seal opens with its ID to the entry, which obeys the schema and carries the record's digest",
       opened["artifact_sha256"] == digest and not T.entry_problems(opened))
    try:
        T.unseal("blr-u-" + "0" * 32, blob)
        ok("a different ID does not open the entry", False)
    except ValueError:
        ok("a different ID does not open the entry", True)
    ct = bytearray(base64.b64decode(blob["ct"]))
    ct[100] ^= 1
    try:
        T.unseal(rid, {**blob, "ct": base64.b64encode(bytes(ct)).decode()})
        ok("an altered entry does not open", False)
    except ValueError:
        ok("an altered entry does not open", True)
    rc2, rid2, text2, _ = make(HOME, ART)
    b2 = json.loads(text2)["sealed"] if text2 else {}
    ok("two seals of the same record share nothing: different ID, name, nonce and ciphertext",
       rc2 == 0 and rid2 != rid and json.loads(text2)["name"] != sub["name"] and b2.get("nonce") != blob["nonce"]
       and b2.get("ct") != blob["ct"])
    ok("every sealed entry is the same size", len(base64.b64decode(blob["ct"])) == len(base64.b64decode(b2["ct"])) == T.PAD)
    # the browser code opens exactly what Python sealed
    if not NODE:
        ok("Node is available to test the Registry page's code", False, "install Node 19 or later")
    else:
        st = {"entries": {sub["name"]: blob}}
        good, got = node_open(os.path.join(HOME, "registry", "lookup.js"), rid, st)
        ok("the Registry page's code opens the entry Python sealed, to the same entry", good and got == opened, got)
        good, got = node_open(os.path.join(HOME, "registry", "lookup.js"), rid2, st)
        ok("...and finds nothing for another ID", not good and "No entry" in str(got), got)
        bad = {"entries": {sub["name"]: {**blob, "ct": base64.b64encode(bytes(ct)).decode()}}}
        good, got = node_open(os.path.join(HOME, "registry", "lookup.js"), rid, bad)
        ok("...and refuses an altered entry", not good, got)
        good, got = node_open(os.path.join(HOME, "registry", "lookup.js"), " " + rid.upper() + " ", st)
        ok("...and accepts the ID with stray spaces or capitals", good, got)

rc, _, _, _ = make(HOME, ART, env_extra={"CI": "true"})
ok("the tool refuses to seal in CI, where the ID would land in a log", rc == 2)
rc, _, _, _ = make(HOME, ART, "--id", "blr-u-" + "1" * 32)
ok("a sealed entry's ID cannot be chosen", rc == 2)
cert = json.loads(json.dumps(art))
cert["baseline"]["tier"] = "certified"
cp = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-a-"), "artifact.json")
json.dump(cert, open(cp, "w"))
ok("a Certified record is not sealed (its assessor must be named)", make(HOME, cp)[0] == 2)
odd = json.loads(json.dumps(art))
odd["run"]["executor"] = {"type": "acme-payments"}
op = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-a-"), "artifact.json")
json.dump(odd, open(op, "w"))
rc, _, text, _ = make(HOME, op)
ok("a value outside the schema (an executor type that could carry a name) is refused", rc == 1 and not text)

# --- publishing ------------------------------------------------------------------------------------
reg = scratch_registry()
entry_file = os.path.join(cwd, "baseline-registry-entry.json")
r = run_tool(HOME, cwd, "--add", entry_file, "--registry", reg, "--check")
ok("--check reads the file and writes nothing", r.returncode == 0 and not os.path.exists(os.path.join(reg, "unlisted.json")))
r = run_tool(HOME, cwd, "--add", entry_file, "--registry", reg)
pub = json.load(open(os.path.join(reg, "unlisted.json"))) if os.path.exists(os.path.join(reg, "unlisted.json")) else {}
ix = json.load(open(os.path.join(reg, "index.json")))
ok("--add publishes the entry and counts it", r.returncode == 0 and sub.get("name") in pub.get("entries", {})
   and ix["systems_registered"] == len(ix["entries"]) + 1, r.stderr[-300:])
r = run_tool(HOME, cwd, "--add", entry_file, "--registry", reg)
ok("the same entry cannot be published twice", r.returncode == 1)
rc, rid3, text3, cwd3 = make(HOME, ART, "--replaces", rid)
r = run_tool(HOME, cwd3, "--add", os.path.join(cwd3, "baseline-registry-entry.json"), "--registry", reg)
pub = json.load(open(os.path.join(reg, "unlisted.json")))
ok("a replacement withdraws the entry it replaces, so the count stays one per system",
   r.returncode == 0 and sub.get("name") not in pub["entries"] and len(pub["entries"]) == 1
   and json.load(open(os.path.join(reg, "index.json")))["systems_registered"] == len(ix["entries"]) + 1)
mal = os.path.join(cwd3, "bad.json")
json.dump({"format": T.FORMAT, "name": "a" * 64, "sealed": {"nonce": "0" * 32, "ct": "AAAA", "tag": "0" * 64}}, open(mal, "w"))
ok("a malformed entry is refused", run_tool(HOME, cwd3, "--add", mal, "--registry", reg).returncode == 1)
json.dump({"format": T.FORMAT, "name": "b" * 64, "sealed": {**blob, "organization": "Acme"}}, open(mal, "w"))
ok("an entry carrying anything beside the seal is refused", run_tool(HOME, cwd3, "--add", mal, "--registry", reg).returncode == 1)
r = run_tool(HOME, cwd, ART, "--unlisted")
ok("the tool will not overwrite an earlier entry file (whose ID would be lost)", r.returncode == 2)

# --- the checks are load-bearing -------------------------------------------------------------------
def mutated_tool(old, new):
    home = tempfile.mkdtemp(prefix="bl-gate21-mut-")
    os.makedirs(os.path.join(home, "tools"))
    src = open(os.path.join(HOME, "tools", "registry_entry.py")).read()
    if src.count(old) != 1:
        return None
    open(os.path.join(home, "tools", "registry_entry.py"), "w").write(src.replace(old, new))
    return home


def leaks(home) -> bool:
    rc, rid, text, _ = make(home, ART)
    if rc != 0 or not text:
        return True
    s = json.loads(text)
    try:
        opened = load_tool(home).unseal(rid, s["sealed"])
    except Exception:
        return True
    try:
        T.unseal(rid, s["sealed"])
    except Exception:
        return True
    tampered = bytearray(base64.b64decode(s["sealed"]["ct"]))
    tampered[5] ^= 1
    try:
        load_tool(home).unseal(rid, {**s["sealed"], "ct": base64.b64encode(bytes(tampered)).decode()})
        return True
    except ValueError:
        opened_altered = False
    return opened_altered or (rid in text or digest in text or bool(T.blob_problem(s["sealed"])) or s["name"] != T.entry_name(rid)
            or opened != T.unseal(rid, s["sealed"]))


TOOL_MUTATIONS = [
    ("the tag is not checked", "    if not hmac.compare_digest(want, str(blob[\"tag\"])):\n", "    if False:\n"),
    ("entries are not padded", "    pt += b\" \" * (PAD - len(pt))\n", ""),
    ("the entry is written in the clear too", '    out = {"format": FORMAT, "name": entry_name(rid), "sealed": seal(rid, entry)}\n',
     '    out = {"format": FORMAT, "name": entry_name(rid), "sealed": seal(rid, entry), "entry": entry}\n'),
    ("the name is the ID's plain hash", '    return _k(rid, "name").hex()\n', '    return hashlib.sha256(rid.encode()).hexdigest()\n'),
    ("the keys do not depend on the ID", '    return hmac.new(rid.encode("utf-8"), ("baseline-registry-v1/" + label).encode(), hashlib.sha256).digest()\n',
     '    return hmac.new(b"fixed", ("baseline-registry-v1/" + label).encode(), hashlib.sha256).digest()\n'),
]
caught = 0
for what, old, new in TOOL_MUTATIONS:
    home = mutated_tool(old, new)
    if home is None:
        problems.append(f"mutation '{what}': its target is not in registry_entry.py exactly once"); continue
    noticed = leaks(home)
    if what == "the keys do not depend on the ID":
        # a fixed key still round-trips; what must catch it is that another ID opens the entry
        _, _, mtext, _ = make(home, ART)
        try:
            load_tool(home).unseal("blr-u-" + "f" * 32, json.loads(mtext)["sealed"])
            noticed = True
        except Exception:
            noticed = noticed or False
    if noticed:
        caught += 1
    else:
        problems.append(f"mutation '{what}' went unnoticed")
if NODE and sub:
    jsrc = open(os.path.join(HOME, "registry", "lookup.js")).read()
    old = "        if (hex(tag) !== String(blob.tag)) throw new Error('That ID does not open any entry.');\n"
    if jsrc.count(old) != 1:
        problems.append("mutation 'the page does not check the tag': its target is not in lookup.js exactly once")
    else:
        mj = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-js-"), "lookup.js")
        open(mj, "w").write(jsrc.replace(old, ""))
        # a wrong tag on an intact entry: refused by the real code, opened once the check is gone
        bad = {"entries": {sub["name"]: {**blob, "tag": "0" * 64}}}
        real, _ = node_open(os.path.join(HOME, "registry", "lookup.js"), rid, bad)
        good, _ = node_open(mj, rid, bad)
        ok("the Registry page's code refuses an entry whose tag is wrong", not real)
        if good:
            caught += 1
        else:
            problems.append("mutation 'the page does not check the tag' went unnoticed")
total = len(TOOL_MUTATIONS) + (1 if NODE and sub else 0)

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: sealed entries hold nothing readable without their ID, open only with it and only "
      f"unaltered, the Registry page opens exactly what the tool sealed, the count is what is published; "
      f"{caught} of {total} mutations caught")
