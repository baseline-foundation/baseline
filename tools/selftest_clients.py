#!/usr/bin/env python3
"""Self-test of tools/client_overview.py: no client sees another, nothing open is hidden, and a page that would be wrong is not written."""
import copy
import datetime as dt
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import client_overview as w  # noqa: E402

TODAY = dt.date(2027, 1, 20)
CTL = sorted(w.known_controls())
N = len(CTL)


def rec(subject, changes=None, made="2027-01-10", drop=()):
    return {"run": {"finished": made + "T00:00:00+00:00"}, "subject": {"name": subject}, "findings": [{"title": "SECRET-FINDING"}],
            "controls": [{"id": c, "title": "t", "status_detail": (changes or {}).get(c, "satisfied"), "maps": {"soc2_tsc": ["CC1"]}} for c in CTL if c not in drop]}


P, A = {"BL-AC-01": "exception", "BL-PT-01": "not-applicable"}, {"BL-AC-02": "partial", "BL-PT-01": "not-applicable", "BL-AC-03": "deviation-accepted"}
AI = {"client": "alpha", "reviewed_on": "2027-01-05", "systems": [{"name": "Bot <x>", "provider": "P", "purpose": "helps", "data": "questions", "autonomy": "drafts", "owner": "SECRET-OWNER"}]}
FILES = {"p.json": rec("plat", P), "a.json": rec("site-a", A), "b.json": rec("site-b"), "ai.json": AI, "none.json": {"client": "bta", "reviewed_on": "2027-01-05", "systems": []}}
CFG = {"organization": "Host", "contact": "s@example.com", "shared": [{"name": "Platform", "record": "p.json", "subject": "plat"}],
       "clients": [{"id": "alpha", "name": "Alpha Café Co", "systems": [{"name": "Site <b>", "where": "AWS", "record": "a.json", "subject": "site-a"}], "ai_inventory": "ai.json"},
                   {"id": "bta", "name": "Beta & Sons", "systems": [{"name": "Shop", "record": "b.json", "subject": "site-b"}], "ai_inventory": "none.json"}]}
bad = []


def run(cfg=CFG, files=FILES, only=None):
    with tempfile.TemporaryDirectory() as d:
        for n, v in files.items():
            with open(os.path.join(d, n), "w", encoding="utf-8") as fh:
                json.dump(v, fh)
        return w.build(cfg, d, TODAY, only)


def edit(f):
    c = copy.deepcopy(CFG)
    f(c)
    return c


pages = run()
for want, where in ((f"<b>{N - 4} of {N - 1}</b>", "alpha"), ("<b>1</b>partly", "alpha"), ("<b>2</b>not yet", "alpha"), (f"<b>{N - 1} of {N}</b>", "bta"), ("Bot &lt;x&gt;", "alpha"),
                    ("Site &lt;b&gt;", "alpha"), ("DRAFT", "alpha"), ("Another 1 of", "alpha"), ("No AI is used", "bta"), ("Beta &amp; Sons", "bta")):
    if want not in pages[where]:
        bad.append(f"{where} does not say {want}")
for cid, other in (("alpha", "Beta"), ("bta", "Alpha")):
    for no in (other, "SECRET", "BL-AC-01"):
        if no in pages[cid]:
            bad.append(f"{cid}'s page says {no}")
def sign(sha, on="2027-01-15"):
    return edit(lambda c: c["clients"][0].update(approved_by="Security lead", approved_on=on, approved_sha256=sha))


SHA = w.mark_of(pages["alpha"])
signed = run(sign(SHA))
if "DRAFT" in signed["alpha"] or "Approved for release by Security lead" not in signed["alpha"] or "DRAFT" not in signed["bta"]:
    bad.append("the approval did not stay with its own client")
for name, files in (("a worse record", dict(FILES, **{"a.json": rec("site-a", dict(A, **{"BL-SC-01": "exception"}))})),
                    ("a gap moved from one control to another in the same area", dict(FILES, **{"a.json": rec("site-a", {**A, "BL-AC-02": "satisfied", "BL-AC-04": "partial"})})),
                    ("another AI list", dict(FILES, **{"ai.json": dict(AI, systems=[dict(AI["systems"][0], autonomy="decides")])}))):
    if "DRAFT" not in run(sign(SHA), files)["alpha"]:
        bad.append(f"an approval still stood after {name}")
for name, files, want in (("dropped by its own record", dict(FILES, **{"a.json": rec("site-a", A, drop=("BL-AI-03",))}), f"<b>{N - 5} of {N - 1}</b>"),
                          ("not applicable in one and absent from the other", dict(FILES, **{"a.json": rec("site-a", A, drop=("BL-PT-01",))}), f"<b>{N - 4} of {N}</b>")):
    if want not in run(files=files)["alpha"]:
        bad.append(f"a control {name} was not counted as not yet shown")


def named(where):
    return edit(lambda c: c["clients"][0]["systems"][0].update(where=where))


REFUSE = [(f"another client named as {n!r}", named(n), FILES) for n in ("Shared with beta & sons", "beta_and-sons.org", "Beta\u00a0  Sons", "account bta_prod", "BETA AND SONS")]
for name, seen in (("Ørsted Museum", "Orsted Museum"), ("Łódź Tours", "Lodz Tours"), ("Harbor Museum, Inc.", "the Harbor Museum site"), ("The Harbor Museum", "Harbor Museum"),
                   ("Harbor Museum Co., Ltd.", "harbor-museum"), ("Beta Sons", "B\u0435t\u0430 S\u043ens"), ("Straße Kunst", "strasse kunst"),
                   ("Müller Tours", "Mueller Tours"), ("Mueller Tours", "Müller Tours"), ("Harbor Museum", "\u0397ARBOR \u039cUSEUM"), ("Ace Ltd", "shared with ACE"), ("A B C Co", "a.b.c. account"), ("Art Company", "art_prod")):
    REFUSE.append((f"another client, {name!r}, named as {seen!r}", edit(lambda c, n=name, s=seen: (c["clients"][1].update(name=n), c["clients"][0]["systems"][0].update(where=s))), FILES))
REFUSE += [
    ("another client named, with accents left out", edit(lambda c: c["clients"][1]["systems"][0].update(where="alpha cafe co")), FILES),
    ("two clients on one record", CFG, dict(FILES, **{"b.json": FILES["a.json"]})),
    ("one record under two paths", edit(lambda c: c["clients"][1]["systems"][0].update(record="./a.json", subject="site-a")), FILES),
    ("a client on the shared record", edit(lambda c: c["clients"][1]["systems"][0].update(record="p.json", subject="plat")), FILES),
    ("two clients' records swapped", CFG, dict(FILES, **{"a.json": FILES["b.json"], "b.json": FILES["a.json"]})),
    ("two clients with one subject", edit(lambda c: [x["systems"][0].update(subject="web site") for x in c["clients"]]),
     dict(FILES, **{"a.json": rec("web site", A), "b.json": rec("web site")})),
    ("two clients' AI lists swapped", CFG, dict(FILES, **{"ai.json": FILES["none.json"], "none.json": AI})),
    ("an AI list that does not say whose it is", CFG, dict(FILES, **{"none.json": {"reviewed_on": "2027-01-05", "systems": []}})),
    ("a record with no subject given", edit(lambda c: c["clients"][0]["systems"][0].pop("subject")), FILES),
    ("two clients on one AI list", edit(lambda c: c["clients"][1].update(ai_inventory="./ai.json")), FILES),
    ("two clients with one id", edit(lambda c: c["clients"][1].update(id="alpha")), FILES),
    ("an id that is a path", edit(lambda c: c["clients"][0].update(id="../x")), FILES),
    ("an id with a line break", edit(lambda c: c["clients"][0].update(id="alpha\n")), FILES),
    ("a client with no system", edit(lambda c: c["clients"][0].update(systems=[])), FILES),
    ("an old record", CFG, dict(FILES, **{"b.json": rec("site-b", made="2026-09-01")})),
    ("a record from tomorrow", CFG, dict(FILES, **{"b.json": rec("site-b", made="2027-01-21")})),
    ("a record with no date", CFG, dict(FILES, **{"b.json": dict(rec("site-b"), run={})})),
    ("a cut-off record", CFG, dict(FILES, **{"b.json": dict(rec("site-b"), controls=rec("site-b")["controls"][:40])})),
    ("a record where nothing applies", CFG, dict(FILES, **{"b.json": rec("site-b", {c: "not-applicable" for c in CTL})})),
    ("a control listed twice", CFG, dict(FILES, **{"b.json": dict(rec("site-b"), controls=rec("site-b", {"BL-AC-01": "exception"})["controls"] + rec("site-b")["controls"][:1])})),
    ("a control with a broken id", CFG, dict(FILES, **{"b.json": dict(rec("site-b"), controls=rec("site-b")["controls"] + [{"id": "BL", "status_detail": "satisfied"}])})),
    ("an approval older than the record", sign(SHA, "2027-01-01"), FILES),
    ("an approval in the future", sign(SHA, "2027-02-01"), FILES),
    ("an AI with nothing said about its limits", CFG, dict(FILES, **{"ai.json": {"client": "alpha", "reviewed_on": "2027-01-05", "systems": [{"name": "B", "provider": "P", "purpose": "x", "data": "y"}]}})),
    ("an AI list with no date", CFG, dict(FILES, **{"ai.json": {"client": "alpha", "systems": []}})),
    ("an old AI list", CFG, dict(FILES, **{"ai.json": dict(AI, reviewed_on="2026-06-01")})),
]
for name in ("Ace Ltd", "Art Company", "The Art Co", "Able, Inc.", "Host", "Site One Ltd"):   # ordinary names must not match the page's own words
    try:
        run(edit(lambda c, n=name: c["clients"][1].update(name=n)))
    except w.Refused as exc:
        bad.append(f"a client called {name!r} stopped every page: {exc}")
try:
    run(edit(lambda c: (c["clients"][0].update(name="Harbor"), c["clients"][1].update(name="Harbor Museum"))))
except w.Refused as exc:
    bad.append(f"a client whose own name holds another's was refused: {exc}")
try:   # a client with no name could be named on another's page without anyone knowing
    run(edit(lambda c: c["clients"][1].pop("name")), only="alpha")
    bad.append("a client with no name was not noticed when only another was asked for")
except w.Refused:
    pass
for name, cfg, files in REFUSE:
    try:
        run(cfg, files)
        bad.append(f"{name} was not refused")
    except w.Refused as exc:
        if name.startswith("another") and "beta" in str(exc).lower():
            bad.append(f"{name}: the refusal names the client")
with tempfile.TemporaryDirectory() as d:   # one bad client stops every page
    with open(os.path.join(d, "clients.json"), "w", encoding="utf-8") as fh:
        json.dump(CFG, fh)
    r = subprocess.run([sys.executable, w.__file__, os.path.join(d, "clients.json"), "--out-dir", os.path.join(d, "out")], capture_output=True, text=True)
    if r.returncode != 1 or os.path.exists(os.path.join(d, "out")):
        bad.append("something was written although a record was missing")
if bad:
    print("client overview FAILED:\n  " + "\n  ".join(bad))
    sys.exit(1)
print(f"  ok   client overview: no client is named to another, what is open is counted, an approval holds only for the page that was read, and {len(REFUSE) + 2} pages that would be wrong are refused")
