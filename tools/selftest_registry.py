#!/usr/bin/env python3
"""Self-test gate 21: the Registry keeps organizations confidential (registry 0.3.0).

An unlisted entry names nothing: it is published under the SHA-256 of a random ID that only
the organization holds, and carries only the tier, dates, versions, result counts and the
digest of the record. This gate builds entries with tools/registry_entry.py and checks that
nothing identifying leaks into them, that the ID never appears in what is written, that the
public count is the count of what is published, and that every committed entry obeys the
unlisted schema. Then it breaks the tool in a scratch copy and the checks must notice.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCHEMA = json.load(open(os.path.join(HOME, "registry", "unlisted.schema.json")))
ALLOWED = set(SCHEMA["properties"])
SUMMARY = set(SCHEMA["properties"]["summary"]["properties"])
problems: list[str] = []
count = 0


def ok(label, cond, detail=""):
    global count
    count += 1
    if not cond:
        problems.append(label + (f"\n        {detail}" if detail else ""))


def entry_problems(path: str) -> list:
    """What is wrong with one committed or generated unlisted entry, against the schema."""
    out = []
    name = os.path.basename(path)
    if not re.fullmatch(r"[0-9a-f]{64}\.json", name):
        return [f"{name}: not named <sha256>.json"]
    try:
        e = json.load(open(path))
    except Exception as exc:
        return [f"{name}: not JSON ({exc})"]
    if not isinstance(e, dict):
        return [f"{name}: not an object"]
    extra = set(e) - ALLOWED
    missing = set(SCHEMA["required"]) - set(e)
    if extra:
        out.append(f"{name}: fields the schema does not allow: {sorted(extra)}")
    if missing:
        out.append(f"{name}: missing {sorted(missing)}")
    if e.get("key") != name[:-5]:
        out.append(f"{name}: key does not match the file name")
    s = e.get("summary") if isinstance(e.get("summary"), dict) else {}
    if set(s) != SUMMARY:
        out.append(f"{name}: summary fields are not exactly the schema's")
    elif any(not isinstance(v, int) or v < 0 for v in s.values()) or \
            sum(v for k, v in s.items() if k != "controls") != s["controls"]:
        out.append(f"{name}: summary does not add up to its control count")
    for k in ("artifact_sha256",):
        if not re.fullmatch(r"[0-9a-f]{64}", str(e.get(k, ""))):
            out.append(f"{name}: {k} is not a SHA-256")
    if e.get("tier") != "attested":
        out.append(f"{name}: an unlisted entry is Attested")
    return out


def index_problems(registry: str) -> list:
    idx = json.load(open(os.path.join(registry, "index.json")))
    folder = os.path.join(registry, "unlisted")
    files = sorted(f for f in os.listdir(folder) if f.endswith(".json")) if os.path.isdir(folder) else []
    out = []
    for f in files:
        out += entry_problems(os.path.join(folder, f))
    rows = idx.get("unlisted", [])
    if len(rows) != len(files):
        out.append(f"index.json lists {len(rows)} unlisted entries; {len(files)} are published")
    if any(set(r) != {"stale_after"} for r in rows):
        out.append("index.json's unlisted rows carry more than a stale_after date")
    if idx.get("systems_registered") != len(idx.get("entries", [])) + len(files):
        out.append("systems_registered is not the count of listed and unlisted entries")
    return out


def make(tool_home: str, artifact: str, registry: str, *extra):
    r = subprocess.run([sys.executable, os.path.join(tool_home, "tools", "registry_entry.py"), artifact,
                        "--unlisted", "--registry", registry, *extra], capture_output=True, text=True, timeout=60)
    m = re.search(r"Registry ID[^:]*: (blr-u-[0-9a-f]{32})", r.stderr)
    return r.returncode, (m.group(1) if m else ""), r.stderr


def scratch_registry() -> str:
    d = tempfile.mkdtemp(prefix="bl-gate21-")
    reg = os.path.join(d, "registry")
    os.makedirs(reg)
    shutil.copy(os.path.join(HOME, "registry", "index.json"), reg)
    os.makedirs(os.path.join(reg, "unlisted"))
    return reg


# --- the committed registry ---------------------------------------------------------------------
ok("every committed unlisted entry obeys the schema, and the count is what is published",
   not index_problems(os.path.join(HOME, "registry")), index_problems(os.path.join(HOME, "registry")))
stub = open(os.path.join(HOME, "registry", "unlisted", "index.html")).read()
ok("the unlisted folder has a stub page, so it can never be listed", "noindex" in stub)
ht = open(os.path.join(HOME, ".htaccess")).read()
ok("the site asks search engines not to index unlisted entries",
   'X-Robots-Tag "noindex, nofollow" env=BASELINE_UNLISTED' in ht and "^/registry/unlisted/" in ht)
page = open(os.path.join(HOME, "registry", "index.html")).read()
ok("the Registry page hashes the ID before it asks for anything",
   "crypto.subtle.digest('SHA-256'" in page and "fetch('/registry/unlisted/' + hex(h)" in page
   and "encodeURIComponent(id)" not in page)

# --- the tool ------------------------------------------------------------------------------------
ART = os.path.join(HOME, "examples", "example-artifact.json")
art = json.load(open(ART))
reg = scratch_registry()
rc, rid, err = make(HOME, ART, reg)
files = os.listdir(os.path.join(reg, "unlisted"))
ok("the tool writes one unlisted entry and prints an ID", rc == 0 and len(files) == 1 and rid, err[-300:])
if files and rid:
    path = os.path.join(reg, "unlisted", files[0])
    text = open(path).read()
    ok("the entry is published under the SHA-256 of the ID", files[0] == hashlib.sha256(rid.encode()).hexdigest() + ".json")
    ok("the entry obeys the schema", not entry_problems(path), entry_problems(path))
    ok("the ID itself appears nowhere in what is written", rid not in text and rid not in open(os.path.join(reg, "index.json")).read())
    names = [art["subject"].get("name", ""), art["subject"].get("boundary", ""), *art["standards"].keys()]
    ok("the entry names no system, boundary or framework", not any(n and n in text for n in names),
       [n for n in names if n and n in text])
    ok("the entry's digest is the artifact's", json.load(open(path))["artifact_sha256"] ==
       hashlib.sha256(open(ART, "rb").read()).hexdigest())
    ok("the index counts it, and lists only its stale-after date", not index_problems(reg), index_problems(reg))
rc, rid2, _ = make(HOME, ART, reg)
ok("two registrations of the same record get different IDs", rc == 0 and rid2 and rid2 != rid)
ok("...and both are counted", json.load(open(os.path.join(reg, "index.json")))["systems_registered"]
   == len(json.load(open(os.path.join(reg, "index.json")))["entries"]) + 2)
rc, _, _ = make(HOME, ART, scratch_registry(), "--id", "acme-production")
ok("an ID that is not blr-u- and 32 hex characters is refused", rc == 2)
cert = json.loads(json.dumps(art))
cert["baseline"]["tier"] = "certified"
cp = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-a-"), "artifact.json")
json.dump(cert, open(cp, "w"))
rc, _, _ = make(HOME, cp, scratch_registry())
ok("a Certified record is not unlisted (its assessor must be named)", rc == 2)
odd = json.loads(json.dumps(art))
odd["controls"] = odd["controls"][:3] + [dict(odd["controls"][0], status_detail="made-up")]
op = os.path.join(tempfile.mkdtemp(prefix="bl-gate21-a-"), "artifact.json")
json.dump(odd, open(op, "w"))
r2 = scratch_registry()
rc, _, _ = make(HOME, op, r2)
ok("a record whose counts do not add up is refused, and nothing is written",
   rc == 1 and not os.listdir(os.path.join(r2, "unlisted")))
bad = scratch_registry()
open(os.path.join(bad, "unlisted", "0" * 64 + ".json"), "w").write(json.dumps(
    {**json.load(open(path)), "key": "0" * 64, "organization": "Acme"}))
ok("a committed entry carrying a name is caught", any("does not allow" in p for p in index_problems(bad)))

# --- the checks are load-bearing -------------------------------------------------------------------
MUTATIONS = [
    ("the entry names the system", '        "key": key,\n', '        "key": key,\n        "subject": a["subject"]["name"],\n'),
    ("the entry carries the ID", '        "key": key,\n', '        "key": key, "id": rid,\n'),
    ("the count is not kept", "    if os.path.isfile(os.path.join(args.registry, \"index.json\")):\n        recount(args.registry)\n", ""),
    ("the file is named by the ID itself", '    out = os.path.join(folder, key + ".json")\n', '    out = os.path.join(folder, rid + ".json")\n'),
]
src = open(os.path.join(HOME, "tools", "registry_entry.py")).read()
caught = 0
for what, old, new in MUTATIONS:
    if src.count(old) != 1:
        problems.append(f"mutation '{what}': its target is not in registry_entry.py exactly once"); continue
    home = tempfile.mkdtemp(prefix="bl-gate21-mut-")
    os.makedirs(os.path.join(home, "tools"))
    open(os.path.join(home, "tools", "registry_entry.py"), "w").write(src.replace(old, new))
    reg = scratch_registry()
    rc, rid, _ = make(home, ART, reg)
    fs = os.listdir(os.path.join(reg, "unlisted"))
    noticed = rc != 0 or bool(index_problems(reg)) or any(
        rid and rid in open(os.path.join(reg, "unlisted", f)).read() for f in fs)
    if noticed:
        caught += 1
    else:
        problems.append(f"mutation '{what}' went unnoticed")

if problems:
    for p in problems:
        print(f"  FAIL {p}")
    sys.exit(1)
print(f"  ok   {count} cases: unlisted entries name nothing and are published under the hash of an ID that is "
      f"never written; the public count is what is published; committed entries obey the schema; "
      f"{caught} of {len(MUTATIONS)} mutations caught")
