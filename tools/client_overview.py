#!/usr/bin/env python3
"""A security overview to give a client: one page for each client you host, from your Baseline records.

    python3 tools/client_overview.py clients.json --out-dir overviews/ [--client ID] [--today YYYY-MM-DD]

You host several clients on shared infrastructure (for example, in one AWS organization). Each client wants to know
how its own system is protected, and must never learn who else you host. Run Baseline once for the shared platform
and once for each client's part, list them in clients.json, and this writes one page a client:

  {"organization": "Example Hosting", "contact": "security@example.com",
   "shared": [{"name": "Shared AWS platform", "record": "records/platform.json", "subject": "platform"}],
   "clients": [{"id": "client-a", "name": "Client A",
                "systems": [{"name": "Website", "where": "AWS, us-east-1, its own account", "record": "records/client-a.json",
                              "subject": "client-a-site"}],
                "ai_inventory": "records/client-a-ai.json",
                "client_does": ["Approves who may sign in to its own site"],
                "approved_by": "Security lead", "approved_on": "2027-01-10",
                "approved_sha256": "..."}]}

Paths are relative to clients.json. "subject" is the subject the record itself carries (from its scope file), so a
record put beside the wrong client is refused; no two systems may share one. "ai_inventory" is a list of only the AI used
for that client, in the form of examples/ai-inventory.example.json, with "client" set to that client's id and "reviewed_on"
to the day it was checked; an empty "systems" list there says none is used. Leave it out and the page says it has not
been recorded.

What the page says, and does not:
- A control counts as in place only when every record behind that client says so: the shared platform's and its own.
  One that a record says nothing about counts as not yet shown.
- What is not in place is counted openly, and so is what does not apply. Which one it is, and why, is left out, because
  that helps an attacker; the page says to ask for it. Findings and evidence never appear.
- It prints what you type in clients.json and the AI inventory. Use roles, not people's names, and no account numbers.
- No other client is named. Every other client's name and id is looked for before anything is written, ignoring case,
  spaces, punctuation, accents, letters that look alike in Latin, Greek and Cyrillic, a leading "The", and endings such as
  "Inc." A name of under six letters is looked for as a word of its own, so "AceSite" is not seen as "Ace". It cannot know
  a nickname, a project name, a misspelling or a name in another script.
- Until a person approves it, the page says DRAFT across the top. An approval is for exactly what that person read: the
  run prints a fingerprint for each draft, and "approved_sha256" must be that. If the page, a record behind it or the AI
  list changes, it is a draft again.
- It says when each record was made. A record over 100 days old is refused: it no longer describes the system.

A run that is refused writes nothing. Pages from an earlier run stay where they are: remove them if they are wrong.

It is a summary of evidence, not a certificate. Standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import html
import json
import os
import re
import sys
import unicodedata

MAX_AGE_DAYS = 100
DRAFT = '<div class="draft">DRAFT. Nobody has approved this to be sent.</div>'
AREAS = [
    ("Who can get in", "Accounts, permissions, sign-in and remote access", ("AC", "IA")),
    ("Protecting data and connections", "Encryption, network boundaries, certificates and separation of systems", ("SC", "MP", "PE")),
    ("Finding and fixing weaknesses", "Updates, scanning, malicious code, and keeping software genuine", ("SI", "RA", "SA", "CA")),
    ("Controlled changes", "Settings, reviewed changes and maintenance", ("CM", "MA")),
    ("Records and monitoring", "Security logs, and someone looking at them", ("AU",)),
    ("Staying available", "Backups, restoring, and keeping going through a failure", ("CP",)),
    ("When something goes wrong", "Incident response, and telling the people affected", ("IR",)),
    ("Artificial intelligence", "What AI is used, its limits, and who oversees it", ("AI",)),
    ("Personal information", "What is held, why, and people's rights over it", ("PT", "PI")),
    ("People, policies and suppliers", "Responsibilities, training, policies, and the companies relied on", ("PL", "GV", "PS", "AT", "SR")),
]
STANDARDS = {"nist_800_53_r5": "NIST SP 800-53 (moderate)", "nist_800_171_r3": "NIST SP 800-171 Rev 3", "iso_27001_2022": "ISO/IEC 27001:2022 Annex A",
             "soc2_tsc": "SOC 2 criteria", "hipaa_security_rule": "HIPAA Security Rule", "iso_42001": "ISO/IEC 42001 Annex A", "nist_ai_rmf": "NIST AI RMF"}
# Best first. A client's result for a control is the worst among its records, leaving out those it does not apply to.
RANK = {"in place": 0, "partly": 1, "not yet": 2}
LABEL = {"in place": "In place", "partly": "Partly in place", "not yet": "Not yet shown"}


class Refused(Exception):
    """Something that would make a page wrong, or show a client what it must not see."""


def text(v, what: str) -> str:
    if not isinstance(v, str) or not v.strip():
        raise Refused(f"{what} is missing")
    return v.strip()


def load(base: str, rel, what: str):
    path = os.path.join(base, text(rel, what))
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        raise Refused(f"{what} could not be read: {rel} ({type(exc).__name__})") from None


def known_controls() -> set:
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "catalog", "crosswalk.json"), encoding="utf-8") as fh:
        return {c["id"] for c in json.load(fh)["controls"]}


def record(base: str, entry: dict, what: str, today: dt.date) -> dict:
    """One Baseline record, with its date and each control's result in the page's own words."""
    if not isinstance(entry, dict):
        raise Refused(f"{what} is not a list of systems")
    name = text(entry.get("name"), f"{what}: a system's name")
    a = load(base, entry.get("record"), f"{name}: its record")
    try:
        made = dt.date.fromisoformat(str((a.get("run") or {}).get("finished") or "")[:10])
    except ValueError:
        raise Refused(f"{name}: its record has no date") from None
    age = (today - made).days
    if not 0 <= age <= MAX_AGE_DAYS:
        raise Refused(f"{name}: its record is dated {made}, {age} days ago. Run Baseline again first (the limit is {MAX_AGE_DAYS} days)")
    subject = str((a.get("subject") or {}).get("name") or "") if isinstance(a.get("subject"), dict) else str(a.get("subject") or "")
    if text(entry.get("subject"), f"{name}: the subject its record should carry") != subject:
        raise Refused(f"{name}: its record is about something else (its subject is not the one clients.json gives)")
    results, titles = {}, {}
    for c in a.get("controls") or []:
        cid, detail = text(c.get("id"), f"{name}: a control's id"), c.get("status_detail")
        if not re.fullmatch(r"BL-[A-Z]{2}-\d{2}", cid) or cid in results:
            raise Refused(f"{name}: its record is malformed (a control's id is wrong, or there twice)")
        titles[cid] = str(c.get("title") or "")
        if detail == "not-applicable":
            results[cid] = None
        else:   # anything not known to be a pass is not one, an accepted risk included
            results[cid] = {"satisfied": "in place", "partial": "partly"}.get(detail, "not yet")
    missing = known_controls() - set(results)
    if len(missing) > 10:   # an older Baseline has a few fewer; a cut-off record has many
        raise Refused(f"{name}: its record holds only {len(results)} of Baseline's {len(known_controls())} controls")
    if not any(results.values()):
        raise Refused(f"{name}: its record says no control applies to it, so it shows nothing")
    maps = {c["id"]: sorted(k for k, v in (c.get("maps") or {}).items() if v) for c in a["controls"]}
    return {"name": name, "where": str(entry.get("where") or ""), "made": made, "results": results, "titles": titles, "maps": maps}


def combine(records: list[dict]) -> dict:
    """{control: result or None}: the worst result among the records, leaving out those it does not apply to.
    A control that Baseline has and a record says nothing about is not yet shown, never a pass and never left out."""
    out = {}
    for cid in known_controls() | {c for r in records for c in r["results"]}:
        said = [r["results"][cid] if cid in r["results"] else "not yet" for r in records]
        said = [x for x in said if x]
        out[cid] = max(said, key=RANK.get) if said else None
    return out


def ai_block(base: str, client: dict, today: dt.date) -> str:
    """The AI part of a client's page, from a list that names that client."""
    e = html.escape
    if client.get("ai_inventory") is None:
        return "<p>Which AI is used for you has not been recorded yet.</p>"
    inv = load(base, client["ai_inventory"], "the client's AI inventory")
    systems = inv.get("systems") if isinstance(inv, dict) else None
    try:
        checked = dt.date.fromisoformat(str(inv.get("reviewed_on")))
    except (ValueError, AttributeError):
        raise Refused("the client's AI inventory does not say when it was checked (reviewed_on)") from None
    if not 0 <= (today - checked).days <= MAX_AGE_DAYS:
        raise Refused(f"the client's AI inventory was last checked on {checked}. Check it again first (the limit is {MAX_AGE_DAYS} days)")
    when = f'<p class="soft">Checked {checked:%B %-d, %Y}.</p>'
    if inv.get("client") != client["id"]:
        raise Refused("the client's AI inventory does not say it is this client's: its \"client\" must be this client's id")
    if not isinstance(systems, list):
        raise Refused("the client's AI inventory has no list of systems")
    if not systems:
        return "<p>No AI is used in what we host for you.</p>" + when
    rows = ""
    for s in systems:
        cells = [text(s.get("name"), "an AI system's name"), text(s.get("purpose"), f"{s.get('name')}: its purpose"),
                 text(s.get("provider"), f"{s.get('name')}: its provider"), text(s.get("data"), f"{s.get('name')}: the data it sees"),
                 text(s.get("autonomy"), f"{s.get('name')}: what it may do by itself")]
        rows += "<tr>" + "".join(f'<td data-l="{h}">{e(c)}</td>' for h, c in zip(("AI", "What it does", "Provider", "Data it sees", "What it may do by itself"), cells)) + "</tr>"
    return ('<table class="stack"><thead><tr><th>AI</th><th>What it does</th><th>Provider</th><th>Data it sees</th>'
            f"<th>What it may do by itself</th></tr></thead><tbody>{rows}</tbody></table>{when}")


CSS = """:root{color-scheme:light}*{box-sizing:border-box}body{margin:0;background:#fff;color:#161d2b;font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:860px;margin:auto;padding:36px 20px 56px}h1{font:600 34px/1.15 Georgia,serif;margin:0 0 6px}h2{font:600 22px/1.25 Georgia,serif;margin:36px 0 10px}
p{margin:8px 0;max-width:70ch}.soft{color:#4c5566}.draft{background:#8a1f17;color:#fff;padding:10px 16px;border-radius:6px;font-weight:600;margin-bottom:22px}
.big{display:flex;flex-wrap:wrap;gap:14px 40px;margin:20px 0 8px}.big b{display:block;font:600 34px/1.1 Georgia,serif}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:#e5e0d4}.bar i{display:block}.g{background:#1e6b4b}.y{background:#c99a3b}.r{background:#b9b2a2}
table{width:100%;border-collapse:collapse;font-size:15px}th{text-align:left;font-size:13px;color:#4c5566}th,td{padding:9px 12px 9px 0;border-bottom:1px solid #dcd5c6;vertical-align:top;overflow-wrap:anywhere}
.a{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr) 9.5em;gap:4px 20px;padding:12px 0;border-bottom:1px solid #dcd5c6;align-items:center}.a small{display:block;color:#4c5566;font-size:14px}.a span{font-size:14px;text-align:right}
footer{margin-top:40px;padding-top:14px;border-top:2px solid #161d2b;font-size:14px;color:#4c5566}
@media(max-width:600px){.a{grid-template-columns:minmax(0,1fr) auto}.a .bar{grid-column:1/-1;grid-row:2}.stack thead{display:none}.stack tr{display:block;padding:10px 0;border-bottom:1px solid #dcd5c6}.stack td{display:block;border:0;padding:2px 0}.stack td::before{content:attr(data-l)": ";font-weight:600}}
@media print{main{padding:0}h2,.a,tr{break-inside:avoid}.bar,.draft{-webkit-print-color-adjust:exact;print-color-adjust:exact}}"""


def approval(client: dict, records: list[dict], fingerprint: str, today: dt.date) -> str:
    """The approval line, or nothing while it is a draft. It holds only for the page the person read."""
    if not (client.get("approved_by") and client.get("approved_on")) or client.get("approved_sha256") != fingerprint:
        return ""
    on = dt.date.fromisoformat(str(client["approved_on"]))
    if on > today or on < max(r["made"] for r in records):
        raise Refused(f"approved_on is {on}: it must be on or after the newest record's date, and not in the future")
    return f"Approved for release by {html.escape(text(client['approved_by'], 'approved_by'))} on {on:%B %-d, %Y}. "


def page(org: str, contact: str, client: dict, shared: list[dict], own: list[dict], ai: str, signed: str = "") -> str:
    e = html.escape
    records = shared + own
    res = {c: r for c, r in combine(records).items()}
    applies = {c: r for c, r in res.items() if r}
    n = {k: sum(1 for r in applies.values() if r == k) for k in RANK}
    total = len(applies)
    if not total:
        raise Refused("no control applies to this client, so there is nothing to say")

    def bar(d):
        t = sum(d.values()) or 1
        return ('<div class="bar" role="img" aria-label="' + e(", ".join(f"{LABEL[k]}: {d[k]}" for k in RANK)) + '">'
                + "".join(f'<i class="{c}" style="width:{100 * d[k] / t:.2f}%"></i>' for k, c in zip(RANK, "gyr") if d[k]) + "</div>")

    areas, placed = "", set()
    for name, what, fams in AREAS:
        mine = [r for c, r in applies.items() if c.split("-")[1] in fams]
        placed |= {c for c in applies if c.split("-")[1] in fams}
        if mine:
            d = {k: mine.count(k) for k in RANK}
            areas += (f'<div class="a"><div><strong>{e(name)}</strong><small>{e(what)}</small></div>{bar(d)}'
                      f'<span>{d["in place"]} of {len(mine)} in place</span></div>')
        else:
            areas += f'<div class="a"><div><strong>{e(name)}</strong><small>{e(what)}</small></div><div></div><span>Does not apply</span></div>'
    if set(applies) - placed:
        raise Refused(f"controls with no area to show them in: {', '.join(sorted(set(applies) - placed))}")
    std = sorted({s for r in records for c, m in r["maps"].items() if applies.get(c) for s in m if s in STANDARDS}, key=list(STANDARDS).index)
    rows = "".join(f'<tr><td data-l="System">{e(r["name"])}{" (shared by the clients we host)" if r in shared else ""}</td>'
                   f'<td data-l="Where">{e(r["where"]) or "—"}</td><td data-l="Checked">{r["made"]:%B %-d, %Y}</td></tr>' for r in records)
    does = client.get("client_does") or []
    if not isinstance(does, list) or not all(isinstance(x, str) for x in does):
        raise Refused("client_does is not a list of sentences")
    n_na = sum(1 for r in res.values() if r is None)
    name = e(client["name"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Security overview for {name}</title><style>{CSS}</style></head><body><main>{"" if signed else DRAFT}
<h1>Security overview</h1><p class="soft">Prepared for {name} by {e(org)}</p>
<p>This says how the systems we host for you are protected, and how far that has been shown with evidence.</p>
<div class="big"><div><b>{n["in place"]} of {total}</b>safeguards in place</div><div><b>{n["partly"]}</b>partly in place</div><div><b>{n["not yet"]}</b>not yet shown</div></div>{bar(n)}
<p class="soft">“In place” means every check behind the safeguard passed, for the shared platform and for your own systems. “Not yet shown” means it is missing, or that we cannot prove it yet. We count both openly. {f"Another {n_na} of Baseline’s safeguards do not apply to these systems, each with a written reason." if n_na else ""}</p>
<h2>By area</h2>{areas}
<h2>What this covers</h2><table class="stack"><thead><tr><th>System</th><th>Where</th><th>Checked</th></tr></thead><tbody>{rows}</tbody></table>
<h2>AI used for you</h2>{ai}
{"<h2>What stays with you</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in does) + "</ul>" if does else ""}
<h2>Standards</h2><p>The safeguards are mapped to {e(", ".join(STANDARDS[s] for s in std))}. This is not a certificate, and it does not say we comply with any of them: only an independent auditor or assessor can.</p>
<h2>Ask us for more</h2><p>For the state of a particular safeguard, or the evidence behind it, write to {e(contact)}. We share details of what is still open privately, because publishing them would help an attacker.</p>
<footer>{signed}Made from {len(records)} Baseline record{"s" if len(records) != 1 else ""}, the oldest dated {min(r["made"] for r in records):%B %-d, %Y}.</footer></main></body></html>
"""


# Letters that Unicode does not split into a plain letter and a mark, and letters of other alphabets that look Latin.
FOLD = str.maketrans({"ø": "o", "ł": "l", "đ": "d", "ð": "d", "ħ": "h", "ı": "i", "ŧ": "t", "ŋ": "n", "æ": "ae", "œ": "oe", "þ": "th",
                      "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "һ": "h", "і": "i", "ј": "j", "к": "k", "ӏ": "l", "м": "m", "н": "h",
                      "о": "o", "р": "p", "ԛ": "q", "г": "r", "ѕ": "s", "т": "t", "у": "y", "ѵ": "v", "ԝ": "w", "х": "x",
                      "α": "a", "β": "b", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x"})
CAPITALS = str.maketrans("ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ", "ABEZHIKMNOPTYX")      # Greek capitals look Latin where the small letters do not
ENDINGS = r"(?:incorporated|inc|llc|llp|ltd|limited|plc|corporation|corp|company|co|gmbh|ag|sa|bv|pty|foundation)"


def squash(t: str) -> str:
    """Letters and digits only, without case or accents, so that "Harbor Museum", "harbor_museum" and "HarborMuseum.org" match."""
    t = unicodedata.normalize("NFKD", html.unescape(t).replace("&", " and ").translate(CAPITALS)).casefold().translate(FOLD)
    return "".join(ch for ch in t if ch.isalnum())


def core(name: str) -> str:
    """A name without a leading "The" and endings such as ", Inc.", unless under three letters would be left."""
    short = re.sub(r"^\s*the\s+", "", name, flags=re.I)
    while True:
        cut = re.sub(rf"[\s,.]+{ENDINGS}[\s.]*$", "", short, flags=re.I)
        if cut == short or len(squash(cut)) < 3:
            return short if len(squash(short)) >= 3 else name
        short = cut


GERMAN = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue", "å": "aa", "Ä": "Ae", "Ö": "Oe", "Ü": "Ue", "Å": "Aa"})


def spellings(t: str) -> list[list[str]]:
    """The words of t, folded, in each way a name is commonly written: "&" as "and" or left out, "ü" as "u" or "ue"."""
    t = unicodedata.normalize("NFC", html.unescape(t))
    ways = [x for u in (t, t.translate(GERMAN)) for x in (u.replace("&", " and "), re.sub(r"\band\b|&", " ", u, flags=re.I))]
    return [[w for w in (squash(x) for x in re.split(r"[\W_]+", unicodedata.normalize("NFKC", way))) if w] for way in ways]


def names_in(typed: list[str], names: list[str]) -> list[str]:
    """The names found in what was typed for a page. A name of under six letters must stand as words of its own: "Ace" is
    not in "place". A longer one is found anywhere, so "HarborMuseum.org" is "Harbor Museum"."""
    hits = []
    for name in names:
        wanted = {"".join(w) for w in spellings(name)} - {""}
        for words in (w for t in typed for w in spellings(t)):
            runs = {"".join(words[a:b]) for a in range(len(words)) for b in range(a + 1, min(len(words), a + 6) + 1)}
            if any(x in runs or (len(x) >= 6 and x in "".join(words)) for x in wanted):
                hits.append(name)
                break
    return hits


def strings(x) -> list[str]:
    """Every piece of text in a value."""
    return [x] if isinstance(x, str) else [s for v in (x.values() if isinstance(x, dict) else x if isinstance(x, list) else []) for s in strings(v)]


def typed_for(cfg: dict, client: dict, base: str) -> list[str]:
    """What people typed that this client's page shows, apart from its own name and the host's."""
    out = [str(cfg.get("contact")), str(client.get("approved_by") or "")] + strings(client.get("client_does"))
    out += [str(e.get(k) or "") for e in (cfg.get("shared") or []) + client["systems"] for k in ("name", "where")]
    if client.get("ai_inventory") is not None:
        systems = load(base, client["ai_inventory"], "the client's AI inventory").get("systems")
        out += [str(s.get(k)) for s in systems for k in ("name", "purpose", "provider", "data", "autonomy")]
    return out


def fingerprint(draft: str, base: str, files: list[str]) -> str:
    """What an approval is for: the page as read, and the exact files it was made from."""
    h = hashlib.sha256(draft.encode("utf-8"))
    for f in files:
        with open(os.path.join(base, f), "rb") as fh:
            h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def build(cfg: dict, base: str, today: dt.date, only: str | None = None) -> dict[str, str]:
    """{client id: page}. Raises before anything is written if any page would be wrong."""
    org, contact = text(cfg.get("organization"), "organization"), text(cfg.get("contact"), "contact")
    clients = cfg.get("clients")
    if not isinstance(clients, list) or not clients:
        raise Refused("clients is empty")
    ids = [text(c.get("id"), "a client's id") for c in clients]
    for i in ids:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", i) or i not in [c.get("id") for c in clients]:
            raise Refused("a client's id may hold only small letters, digits and hyphens: it names the file")
    if len(set(ids)) != len(ids):
        raise Refused("two clients have the same id")
    if only and only not in ids:
        raise Refused(f"there is no client {only}")
    for c in clients:
        text(c.get("name"), f"{c['id']}: its name")
        if len(squash(c["name"])) < 3 or len(squash(c["id"])) < 3:
            raise Refused(f"{c['id']}: a name or id under three letters cannot be looked for in the other clients' pages")
    seen, subjects = {}, set()
    for where, e in [("shared", s) for s in cfg.get("shared") or []] + [(c["id"], s) for c in clients for s in c.get("systems") or []]:
        rel = text(e.get("record") if isinstance(e, dict) else None, f"{where}: a system's record")
        subject = squash(text(e.get("subject"), f"{where}: the subject its record should carry"))
        if subject in subjects:   # with one subject for two systems, their records could be swapped and nothing would show it
            raise Refused(f"{where}: two systems have the same subject. Give each its own name in its scope file, and run Baseline again")
        subjects.add(subject)
        try:
            with open(os.path.join(base, rel), "rb") as fh:
                h = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            continue   # refused where it is read, for the client it belongs to
        if h in seen:
            raise Refused("two systems use the same record; what clients share belongs under shared, once")
        seen[h] = where
    lists = [os.path.realpath(os.path.join(base, c["ai_inventory"])) for c in clients if isinstance(c.get("ai_inventory"), str)]
    if len(set(lists)) != len(lists):
        raise Refused("two clients use the same AI inventory; each needs its own")
    shared = [record(base, s, "shared", today) for s in cfg.get("shared") or []]
    out = {}
    for c in clients:
        if only and c["id"] != only:
            continue
        try:
            if not c.get("systems"):
                raise Refused("it has no systems of its own")
            own = [record(base, s, c["id"], today) for s in c["systems"]]
            ai = ai_block(base, c, today)
            p = page(org, contact, c, shared, own, ai)
            mark = fingerprint(p, base, [s["record"] for s in (cfg.get("shared") or []) + c["systems"]]
                               + ([c["ai_inventory"]] if c.get("ai_inventory") is not None else []))
            signed = approval(c, shared + own, mark, today)
            if signed:
                p = page(org, contact, c, shared, own, ai, signed)
            p = p.replace('<meta name="robots"', f'<meta name="fingerprint" content="{mark}"><meta name="robots"', 1)
        except Refused as exc:
            raise Refused(f"{c['id']}: {exc}") from None
        found = names_in(typed_for(cfg, c, base), [w for o in clients if o is not c for w in (core(o["name"]), o["id"]) if isinstance(w, str) and w.strip()])
        if found:
            raise Refused(f"{c['id']}: its page would name {len(found)} other client(s). Look at its systems, places, AI list, "
                          "client_does, contact and approver")
        out[c["id"]] = p
    return out


def mark_of(p: str) -> str:
    return re.search(r'<meta name="fingerprint" content="([0-9a-f]{64})">', p).group(1)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("clients")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--client", help="only this client, by id")
    ap.add_argument("--today", help="the page's date (for tests)")
    a = ap.parse_args(argv)
    today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    try:
        with open(a.clients, encoding="utf-8") as fh:
            cfg = json.load(fh)
        pages = build(cfg, os.path.dirname(os.path.abspath(a.clients)), today, a.client)
    except (Refused, OSError, ValueError, AttributeError, TypeError, KeyError, IndexError) as exc:
        print(f"Refused, and nothing was written: {exc if isinstance(exc, Refused) else type(exc).__name__ + ': ' + str(exc)}")
        return 1
    os.makedirs(a.out_dir, exist_ok=True)
    for cid, p in pages.items():
        path = os.path.join(a.out_dir, f"{cid}-security-overview.html")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(p)
        print(f"wrote {path}")
        if DRAFT in p:
            print(f"  DRAFT. To approve exactly this page, a person sets approved_by, approved_on and approved_sha256: {mark_of(p)}")
    print("Read each page before you send it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
