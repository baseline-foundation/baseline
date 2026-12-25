#!/usr/bin/env python3
"""Self-test gate 21: the Registry keeps organizations confidential (registry 0.3.0).

An organization's entry is sealed with keys derived from a registry ID, itself derived from an
owner key the organization keeps, and published as an opaque, fixed-size blob; only the count is
public. This gate makes entries with tools/registry_entry.py and checks that:

- nothing readable leaks into what is written (no key, ID, name, result or digest);
- the seal opens only with its ID and only unaltered;
- the browser code (registry/lookup.js, run under Node) opens exactly what Python sealed, and
  refuses an entry that opens but breaks the schema;
- only the owner key can withdraw or replace an entry (not a reader given the ID, not anyone else);
- publishing keeps the count in step, and the committed store is well formed;
- the tool will not show its secrets where they could be logged.

Then it breaks the tool and the browser code in scratch copies, and the checks must notice.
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
LOOKUP = os.path.join(HOME, "registry", "lookup.js")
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


T = load_tool(HOME)


def run_tool(home: str, cwd: str, *args, env_extra=None, stdin_text=None):
    env = {k: v for k, v in os.environ.items() if k not in T.CI_VARS}
    env.update(env_extra or {})
    return subprocess.run([sys.executable, os.path.join(home, "tools", "registry_entry.py"), *args], cwd=cwd,
                          capture_output=True, text=True, env=env, timeout=60,
                          input=stdin_text if stdin_text is not None else "")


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


def make(home: str, artifact: str, *extra, env_extra=None, stdin_text=None, allow=True):
    """Seal an entry in a fresh folder; returns (rc, owner key, ID, written file text, folder, stderr).
    The gate has no terminal, so --allow-ci lets the tool show its secrets on standard error here."""
    cwd = tempfile.mkdtemp(prefix="bl-gate21-cwd-")
    r = run_tool(home, cwd, artifact, "--unlisted", *(("--allow-ci",) if allow else ()), *extra,
                 env_extra=env_extra, stdin_text=stdin_text)
    k = re.search(r"Owner key:\s+(blr-k-[0-9a-f]{32})", r.stderr)
    m = re.search(r"Registry ID:\s+(blr-u-[0-9a-f]{32})", r.stderr)
    path = os.path.join(cwd, "baseline-registry-entry.json")
    return (r.returncode, k.group(1) if k else "", m.group(1) if m else "",
            open(path).read() if os.path.exists(path) else "", cwd, r.stderr)


def add(reg, path, *extra, home=HOME):
    return run_tool(home, os.path.dirname(path), "--add", path, "--registry", reg, *extra)


# --- the committed registry -----------------------------------------------------------------------
store = json.load(open(os.path.join(HOME, "registry", "unlisted.json")))
idx = json.load(open(os.path.join(HOME, "registry", "index.json")))
ok("the committed store is a sealed store, every entry well formed with its withdraw check",
   set(store) <= {"$comment", "format", "entries", "withdrawn"} and store.get("format") == T.FORMAT
   and isinstance(store.get("entries"), dict) and all(
       re.fullmatch(r"[0-9a-f]{64}", n) and not T.blob_problem(b, stored=True) for n, b in store["entries"].items())
   and not set(store["entries"]) & set(store.get("withdrawn", {})))
ok("the public count is the listed entries plus the sealed ones",
   idx.get("systems_registered") == len(idx.get("entries", [])) + len(store.get("entries", {})))
allowed_idx = {"$comment", "registry_version", "status", "updated", "schema", "unlisted_schema", "unlisted_store",
               "systems_registered", "entries"}
ok("the index holds only its known fields, and no sealed entry's name or a registry ID",
   set(idx) <= allowed_idx and not any(n in json.dumps(idx) for n in store.get("entries", {}))
   and "blr-u-" not in json.dumps(idx.get("entries", [])), sorted(set(idx) - allowed_idx))
page = open(os.path.join(HOME, "registry", "index.html")).read()
js = open(LOOKUP).read()
ok("the page opens entries with lookup.js, which fetches the whole store and nothing else",
   '<script src="/registry/lookup.js"></script>' in page and "fetch('/registry/unlisted.json'" in js
   and js.count("fetch(") == 1 and "unlisted/'" not in js)
rid_input = re.search(r'<input[^>]*id="rid"[^>]*>', page)
ok("the ID input is never part of a form submission", rid_input is not None and "name=" not in rid_input.group(0))
ok("the listed table links only https addresses", "https(e.artifact)" in page and "https(e.report)" in page)

# --- sealing ---------------------------------------------------------------------------------------
ART = os.path.join(HOME, "examples", "example-artifact.json")
art = json.load(open(ART))
digest = hashlib.sha256(open(ART, "rb").read()).hexdigest()
rc, key, rid, text, cwd, _ = make(HOME, ART)
ok("the tool seals an entry and shows an owner key and the registry ID derived from it",
   rc == 0 and key and rid and text and T.registry_id(key) == rid)
sub = json.loads(text) if text else {}
blob = sub.get("sealed", {})
fst = {}
rc2, key2, rid2, text2, cwd2, _ = make(HOME, ART)
sub2 = json.loads(text2) if text2 else {}
b2 = sub2.get("sealed", {})
if sub and sub2:
    ok("the file is exactly a sealed entry under the ID's name, with the owner key's withdraw check",
       set(sub) == {"format", "name", "sealed", "wv"} and sub["name"] == T.entry_name(rid)
       and not T.blob_problem(blob) and sub["wv"] == T.withdraw_check(key))
    ok("neither secret, nor the withdraw token, appears in what is written",
       not any(x in text for x in (key, key[6:], rid, rid[6:], T.withdraw_token(key))))
    names = [art["subject"].get("name", ""), art["subject"].get("boundary", ""), *art["standards"].keys()]
    ok("nothing readable leaks: no name, framework, field name or digest",
       digest not in text and not any(n and len(n) > 3 and n in text for n in names)
       and not any(f in text for f in ("summary", "run_on", "artifact_sha256", "attested")))
    opened = T.unseal(rid, blob, sub["wv"])
    ok("the seal opens with its ID to the entry, which obeys the schema and carries the record's digest",
       opened["artifact_sha256"] == digest and not T.entry_problems(opened))
    for label, other in (("a different ID does not open the entry", "blr-u-" + "0" * 32),
                         ("the owner key itself does not open the entry", key)):
        try:
            T.unseal(other, blob, sub["wv"])
            ok(label, False)
        except ValueError:
            ok(label, True)
    ct = bytearray(base64.b64decode(blob["ct"]))
    ct[100] ^= 1
    altered = {**blob, "ct": base64.b64encode(bytes(ct)).decode()}
    try:
        T.unseal(rid, altered, sub["wv"])
        ok("an altered entry does not open", False)
    except ValueError:
        ok("an altered entry does not open", True)
    try:
        T.unseal(rid, blob, "cd" * 32)
        ok("an entry whose withdraw check was swapped does not open", False)
    except ValueError:
        ok("an entry whose withdraw check was swapped does not open", True)
    ok("two seals of the same record share nothing: different keys, ID, name, nonce, ciphertext and check",
       rc2 == 0 and key2 != key and rid2 != rid and sub2["name"] != sub["name"]
       and b2["nonce"] != blob["nonce"] and b2["ct"] != blob["ct"] and sub2["wv"] != sub["wv"])
    ok("every sealed entry is the same size",
       len(base64.b64decode(blob["ct"])) == len(base64.b64decode(b2["ct"])) == T.PAD)

    # the browser code opens exactly what Python sealed, and nothing it should not
    forged = {**opened, "tier": "certified", "executor_type": "independent assessor Acme LLP",
              "summary": {**opened["summary"], "satisfied": 999}}
    fst = {"entries": {sub["name"]: {**T.seal(rid, forged, "ee" * 32), "wv": "ee" * 32}}}
    if not NODE:
        ok("Node is available to test the Registry page's code", False, "install Node 19 or later")
    else:
        st = {"entries": {sub["name"]: {**blob, "wv": sub["wv"]}}}
        good, got = node_open(LOOKUP, rid, st)
        ok("the Registry page's code opens the entry Python sealed, to the same entry", good and got == opened, got)
        good, got = node_open(LOOKUP, rid2, st)
        ok("...and finds nothing for another ID", not good and "No entry" in str(got), got)
        good, got = node_open(LOOKUP, key, st)
        ok("...and the owner key is not taken for the ID", not good, got)
        good, got = node_open(LOOKUP, rid, {"entries": {sub["name"]: altered}})
        ok("...and refuses an altered entry", not good, got)
        good, got = node_open(LOOKUP, rid, {"entries": {sub["name"]: {**blob, "tag": "0" * 64, "wv": sub["wv"]}}})
        ok("...and refuses an entry whose tag is wrong", not good, got)
        good, got = node_open(LOOKUP, rid, {"entries": {sub["name"]: {**blob, "wv": "cd" * 32}}})
        ok("...and refuses an entry whose withdraw check was swapped after sealing", not good, got)
        good, got = node_open(LOOKUP, " " + rid.upper() + " ", st)
        ok("...and accepts the ID with stray spaces or capitals", good, got)
        # someone given the ID can seal anything under its name; the page must refuse what breaks the schema
        good, got = node_open(LOOKUP, rid, fst)
        ok("...and refuses an entry that opens but breaks the schema (tier, executor, counts)", not good, got)
        for field, value in (("extra", 1), ("summary", {**opened["summary"], "controls": 3})):
            good, got = node_open(LOOKUP, rid, {"entries": {sub["name"]: {
                **T.seal(rid, {**opened, field: value}, "ee" * 32), "wv": "ee" * 32}}})
            ok(f"...and refuses an entry with a bad {field}", not good, got)

rc, _, _, t, _, err = make(HOME, ART, env_extra={"CI": "true"}, allow=False)
ok("the tool refuses to seal in CI, where the secrets would land in a log",
   rc == 2 and not t and "refusing to run in CI" in err)
for var in ("TF_BUILD", "JENKINS_URL", "GITHUB_ACTIONS"):
    rc, _, _, t, _, err = make(HOME, ART, env_extra={var: "1"}, allow=False)
    ok(f"...including CI that sets only {var}", rc == 2 and not t and "refusing to run in CI" in err)
rc, _, _, t, _, err = make(HOME, ART, allow=False)
ok("with no terminal to show the secrets on, the tool refuses rather than print them", rc == 2 and not t
   and "blr-k-" not in err and "blr-u-" not in err)
ok("a sealed entry's ID cannot be chosen", make(HOME, ART, "--id", "blr-u-" + "1" * 32)[0] == 2)
cert = json.loads(json.dumps(art))
cert["baseline"]["tier"] = "certified"
cp = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-a-"), "artifact.json")
json.dump(cert, open(cp, "w"))
ok("a Certified record is not sealed (its assessor must be named)", make(HOME, cp)[0] == 2)
odd = json.loads(json.dumps(art))
odd["run"]["executor"] = {"type": "acme-payments"}
op = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-a-"), "artifact.json")
json.dump(odd, open(op, "w"))
rc, _, _, t, _, _ = make(HOME, op)
ok("a value outside the schema (an executor type that could carry a name) is refused", rc == 1 and not t)
r = run_tool(HOME, cwd, ART, "--unlisted", "--allow-ci")
ok("the tool will not overwrite an earlier entry file (whose secrets would be lost)", r.returncode == 2)

# --- publishing, replacing and withdrawing ---------------------------------------------------------
reg = scratch_registry()
base_count = len(json.load(open(os.path.join(reg, "index.json")))["entries"])
f1 = os.path.join(cwd, "baseline-registry-entry.json")


def count_now():
    return json.load(open(os.path.join(reg, "index.json")))["systems_registered"]


def published():
    p = os.path.join(reg, "unlisted.json")
    return json.load(open(p))["entries"] if os.path.exists(p) else {}


work = tempfile.mkdtemp(prefix="bl-gate21-w-")


def submission(fname, **fields):
    p = os.path.join(work, fname)
    json.dump({"format": T.FORMAT, **fields}, open(p, "w"))
    return p


if sub and sub2:
    r = add(reg, f1, "--check")
    ok("--check reads the file and writes nothing", r.returncode == 0 and not published())
    r = add(reg, f1)
    ok("--add publishes the entry with its withdraw check, and counts it",
       r.returncode == 0 and published().get(sub["name"], {}).get("wv") == sub["wv"]
       and count_now() == base_count + 1, r.stderr[-300:])
    ok("--add refreshes the index's date", bool(json.load(open(os.path.join(reg, "index.json"))).get("updated")))
    ok("the same entry cannot be published twice", add(reg, f1).returncode == 1)
    add(reg, os.path.join(cwd2, "baseline-registry-entry.json"))
    before = dict(published())
    # an attacker with no secret, a reader with the ID, and another owner key all fail to withdraw
    ok("a withdrawal with a made-up token is refused",
       add(reg, submission("w1.json", withdraws=sub["name"], withdraw_token="0" * 64)).returncode == 1)
    ok("a reader holding the ID cannot withdraw the entry",
       add(reg, submission("w2.json", withdraws=sub["name"], withdraw_token=T.withdraw_token(rid))).returncode == 1)
    ok("another organization's owner key cannot withdraw the entry",
       add(reg, submission("w3.json", withdraws=sub["name"], withdraw_token=T.withdraw_token(key2))).returncode == 1)
    ok("the published check itself is not a token",
       add(reg, submission("w4.json", withdraws=sub["name"], withdraw_token=sub["wv"])).returncode == 1)
    evil = submission("w5.json", name="ab" * 32, sealed=b2, wv="cd" * 32, withdraws=sub["name"],
                      withdraw_token="0" * 64)
    ok("a replacement with a bad token is refused as a whole", add(reg, evil).returncode == 1)
    ok("none of that changed the store", published() == before)
    # the owner replaces, giving the old owner key on standard input
    rc3, key3, rid3, text3, cwd3, _ = make(HOME, ART, "--replaces", stdin_text=key.upper() + "\n")
    sub3 = json.loads(text3) if text3 else {}
    ok("--replaces reads the old owner key from standard input (any case) and carries its token",
       rc3 == 0 and sub3.get("withdraws") == sub["name"] and sub3.get("withdraw_token") == T.withdraw_token(key)
       and key not in text3)
    ok("--replaces will not take the registry ID in place of the owner key",
       make(HOME, ART, "--replaces", stdin_text=rid + "\n")[0] == 2)
    r = add(reg, os.path.join(cwd3, "baseline-registry-entry.json"))
    ok("the replacement withdraws the old entry and adds the new, so the count stays one per system",
       r.returncode == 0 and sub["name"] not in published() and sub3.get("name") in published()
       and count_now() == base_count + 2, r.stderr[-300:])
    ok("a withdrawal of an entry that is not published is refused",
       add(reg, submission("w6.json", withdraws=sub["name"], withdraw_token=T.withdraw_token(key))).returncode == 1)
    wd = tempfile.mkdtemp(prefix="bl-gate21-wd-")
    r = run_tool(HOME, wd, "--withdraw", stdin_text=key2 + "\n")
    wpath = os.path.join(wd, "baseline-registry-entry.json")
    wsub = json.load(open(wpath)) if os.path.exists(wpath) else {}
    ok("--withdraw writes a file that only withdraws", set(wsub) == {"format", "withdraws", "withdraw_token"},
       r.stderr[-300:])
    r = add(reg, wpath)
    ok("...and publishing it removes the entry and lowers the count",
       r.returncode == 0 and sub2["name"] not in published() and count_now() == base_count + 1, r.stderr[-300:])
    # a former reader of a withdrawn entry cannot put a forgery back under its name
    revived = submission("r1.json", name=sub2["name"], wv="ee" * 32, sealed=T.seal(rid2, T.unseal(rid2, b2, sub2["wv"]), "ee" * 32))
    ok("a withdrawn entry's name is never used again", add(reg, revived).returncode == 1
       and sub2["name"] not in published())
    # someone given an ID before publication can take the name first; the real entry is then refused loudly
    rc4, key4, rid4, text4, cwd4, _ = make(HOME, ART)
    sub4 = json.loads(text4)
    early = submission("e1.json", name=sub4["name"], wv="ee" * 32,
                       sealed=T.seal(rid4, T.unseal(rid4, sub4["sealed"], sub4["wv"]), "ee" * 32))
    add(reg, early)
    r = add(reg, os.path.join(cwd4, "baseline-registry-entry.json"))
    ok("a name already taken is refused, saying the ID was given out before publication",
       r.returncode == 1 and "before this entry was published" in r.stderr, r.stderr[-300:])
    # the token in a replacement file, replayed as a bare withdrawal, cannot block the replacement
    rc5, key5, rid5, text5, cwd5, _ = make(HOME, ART)
    add(reg, os.path.join(cwd5, "baseline-registry-entry.json"))
    rc6, _, _, text6, cwd6, _ = make(HOME, ART, "--replaces", stdin_text=key5 + "\n")
    sub6 = json.loads(text6)
    replay = submission("p1.json", withdraws=sub6["withdraws"], withdraw_token=sub6["withdraw_token"])
    add(reg, replay)
    r = add(reg, os.path.join(cwd6, "baseline-registry-entry.json"))
    ok("a replacement still goes through after its token was replayed as a bare withdrawal",
       r.returncode == 0 and sub6["name"] in published(), r.stderr[-300:])
    rc7, _, _, text7, cwd7, _ = make(HOME, ART, "--replaces", stdin_text=key5 + "\n")
    r = add(reg, os.path.join(cwd7, "baseline-registry-entry.json"))
    ok("one old entry is replaced at most once", rc7 == 0 and r.returncode == 1, r.stderr[-200:])
    # the Foundation retires a name taken early, so readers of that ID stop seeing the other entry
    r = run_tool(HOME, work, "--retire", sub4["name"], "--registry", reg)
    ok("--retire withdraws a name taken early, and it is never used again",
       r.returncode == 0 and sub4["name"] not in published()
       and add(reg, os.path.join(cwd4, "baseline-registry-entry.json")).returncode == 1, r.stderr[-200:])
    ok("--retire refuses a name that is not published",
       run_tool(HOME, work, "--retire", "ab" * 32, "--registry", reg).returncode == 1)
    # a store that is broken fails closed with a plain error, not a traceback
    for bad_store in ([], {"format": T.FORMAT, "entries": {}, "withdrawn": []},
                      {"format": T.FORMAT, "entries": {"a" * 64: {**b2, "wv": "b" * 64}}, "withdrawn": {"a" * 64: "b" * 64}}):
        breg = scratch_registry()
        json.dump(bad_store, open(os.path.join(breg, "unlisted.json"), "w"))
        r = add(breg, f1)
        ok(f"a broken store ({str(bad_store)[:30]}...) is refused with a plain error",
           r.returncode == 1 and "Traceback" not in r.stderr and "error:" in r.stderr, r.stderr[-200:])
    ok("a malformed entry is refused",
       add(reg, submission("m1.json", name="a" * 64, wv="b" * 64,
                           sealed={"nonce": "0" * 32, "ct": "AAAA", "tag": "0" * 64})).returncode == 1)
    ok("an entry carrying anything beside the seal, inside it, is refused",
       add(reg, submission("m2.json", name="b" * 64, wv="c" * 64, sealed={**b2, "organization": "Acme"})).returncode == 1)
    ok("a file carrying an extra field is refused",
       add(reg, submission("m3.json", name="d" * 64, wv="e" * 64, sealed=b2, organization="Acme")).returncode == 1)
    ok("an entry without its withdraw check is refused",
       add(reg, submission("m4.json", name="f" * 64, sealed=b2)).returncode == 1)
    ok("a file that neither adds nor withdraws is refused", add(reg, submission("m5.json")).returncode == 1)


# --- the checks are load-bearing -------------------------------------------------------------------
def mutated_tool(old, new):
    home = tempfile.mkdtemp(prefix="bl-gate21-mut-")
    os.makedirs(os.path.join(home, "tools"))
    src = open(os.path.join(HOME, "tools", "registry_entry.py")).read()
    if src.count(old) != 1:
        return None
    open(os.path.join(home, "tools", "registry_entry.py"), "w").write(src.replace(old, new))
    return home


def seals_badly(home) -> bool:
    rc, k, i, t, _, _ = make(home, ART)
    if rc != 0 or not t:
        return True
    s = json.loads(t)
    M = load_tool(home)
    try:
        opened, theirs = M.unseal(i, s["sealed"], s["wv"]), T.unseal(i, s["sealed"], s["wv"])
    except Exception:
        return True
    tampered = bytearray(base64.b64decode(s["sealed"]["ct"]))
    tampered[5] ^= 1
    opens_altered = other_opens = True
    try:
        M.unseal(i, {**s["sealed"], "ct": base64.b64encode(bytes(tampered)).decode()}, s["wv"])
    except ValueError:
        opens_altered = False
    try:
        M.unseal("blr-u-" + "f" * 32, s["sealed"], s["wv"])
    except ValueError:
        other_opens = False
    return (opens_altered or other_opens or set(s) != {"format", "name", "sealed", "wv"} or i in t
            or digest in t or bool(T.blob_problem(s["sealed"])) or s["name"] != T.entry_name(i)
            or opened != theirs or s["wv"] != T.withdraw_check(k) or T.registry_id(k) != i)


def published_one(home):
    r = scratch_registry()
    _, _, _, t, c, _ = make(HOME, ART)
    add(r, os.path.join(c, "baseline-registry-entry.json"), home=home)
    return r, json.loads(t)


def withdraws_without_key(home) -> bool:
    r, s = published_one(home)
    p = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-m-"), "w.json")
    json.dump({"format": T.FORMAT, "withdraws": s["name"], "withdraw_token": "0" * 64}, open(p, "w"))
    add(r, p, home=home)
    return s["name"] not in json.load(open(os.path.join(r, "unlisted.json")))["entries"]


def takes_extra_field(home) -> bool:
    r, s = published_one(home)
    p = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-m-"), "x.json")
    json.dump({"format": T.FORMAT, "name": "9" * 64, "sealed": s["sealed"], "wv": "8" * 64, "org": "Acme"}, open(p, "w"))
    return add(r, p, home=home).returncode == 0


def seals_in_ci(home) -> bool:
    """CI must be refused as CI, not only because CI usually has no terminal."""
    c = tempfile.mkdtemp(prefix="bl-gate21-m-")
    r = run_tool(home, c, ART, "--unlisted", env_extra={"TF_BUILD": "True"})
    return "refusing to run in CI" not in r.stderr


def reuses_withdrawn_name(home) -> bool:
    r, s = published_one(home)
    k = None
    # withdraw it with a token we hold: publish our own entry, withdraw it, then re-add under its name
    rc, key, rid, t, c, _ = make(HOME, ART)
    sb = json.loads(t)
    add(r, os.path.join(c, "baseline-registry-entry.json"), home=home)
    wdir = tempfile.mkdtemp(prefix="bl-gate21-m-")
    p = os.path.join(wdir, "w.json")
    json.dump({"format": T.FORMAT, "withdraws": sb["name"], "withdraw_token": T.withdraw_token(key)}, open(p, "w"))
    add(r, p, home=home)
    q = os.path.join(wdir, "again.json")
    json.dump({"format": T.FORMAT, "name": sb["name"], "wv": "ee" * 32,
               "sealed": T.seal(rid, T.unseal(rid, sb["sealed"], sb["wv"]), "ee" * 32)}, open(q, "w"))
    return add(r, q, home=home).returncode == 0


def wv_swappable(home) -> bool:
    M = load_tool(home)
    rc, key, rid, t, c, _ = make(home, ART)
    s = json.loads(t)
    try:
        M.unseal(rid, s["sealed"], "cd" * 32)
        return True
    except ValueError:
        return False


TOOL_MUTATIONS = [
    ("the tag is not checked", "    if not hmac.compare_digest(want, str(blob[\"tag\"])):\n", "    if False:\n",
     seals_badly),
    ("entries are not padded", "    pt += b\" \" * (PAD - len(pt))\n", "", seals_badly),
    ("the entry is written in the clear too",
     '    out = {"format": FORMAT, "name": entry_name(rid), "sealed": seal(rid, entry, wv), "wv": wv,\n',
     '    out = {"format": FORMAT, "name": entry_name(rid), "sealed": seal(rid, entry, wv), "wv": wv, "entry": entry,\n',
     seals_badly),
    ("the name is the ID's plain hash", '    return _k(rid, "name").hex()\n',
     '    return hashlib.sha256(rid.encode()).hexdigest()\n', seals_badly),
    ("the keys do not depend on the secret",
     '    return hmac.new(rid.encode("utf-8"), ("baseline-registry-v1/" + label).encode(), hashlib.sha256).digest()\n',
     '    return hmac.new(b"fixed", ("baseline-registry-v1/" + label).encode(), hashlib.sha256).digest()\n', seals_badly),
    ("the withdraw token is not checked",
     '        if not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), want):\n',
     '        if False:\n', withdraws_without_key),
    ("extra fields in a submission are accepted",
     '    if not isinstance(sub, dict) or sub.get("format") != FORMAT or set(sub) - allowed:\n',
     '    if not isinstance(sub, dict) or sub.get("format") != FORMAT:\n', takes_extra_field),
    ("withdrawn names can be used again",
     '        if name in store["entries"] or name in store["withdrawn"]:\n',
     '        if name in store["entries"]:\n', reuses_withdrawn_name),
    ("the MAC does not cover the withdraw check",
     '    return hmac.new(_k(rid, "mac"), b"baseline-registry-v1/tag" + nonce + ct + str(wv).encode("ascii"),\n',
     '    return hmac.new(_k(rid, "mac"), b"baseline-registry-v1/tag" + nonce + ct + b"",\n', wv_swappable),
    ("CI is not refused", "    return any(os.environ.get(v) for v in CI_VARS)\n", "    return False\n", seals_in_ci),
]
JS_MUTATIONS = [
    ("the page does not check the tag",
     "        if (hex(tag) !== String(blob.tag)) throw new Error('That ID does not open any entry.');\n", "",
     lambda mj: node_open(mj, rid, {"entries": {sub["name"]: {**blob, "tag": "0" * 64, "wv": sub["wv"]}}})[0]),
    ("the page does not check what it opened",
     "        if (bad.length) throw new Error(", "        if (false) throw new Error(",
     lambda mj: node_open(mj, rid, fst)[0]),
]
caught = 0
for what, old, new, noticed_by in TOOL_MUTATIONS:
    home = mutated_tool(old, new)
    if home is None:
        problems.append(f"mutation '{what}': its target is not in registry_entry.py exactly once")
    elif noticed_by(home):
        caught += 1
    else:
        problems.append(f"mutation '{what}' went unnoticed")
if NODE and sub:
    for what, old, new, opens in JS_MUTATIONS:
        if js.count(old) != 1:
            problems.append(f"mutation '{what}': its target is not in lookup.js exactly once")
            continue
        mj = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-js-"), "lookup.js")
        open(mj, "w").write(js.replace(old, new))
        if opens(mj):
            caught += 1
        else:
            problems.append(f"mutation '{what}' went unnoticed")
total = len(TOOL_MUTATIONS) + (len(JS_MUTATIONS) if NODE and sub else 0)

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: sealed entries hold nothing readable without their ID and open only with it and "
      f"only unaltered; the Registry page opens exactly what the tool sealed and refuses what breaks the schema; "
      f"only the owner key withdraws or replaces; the count is what is published; {caught} of {total} mutations caught")
