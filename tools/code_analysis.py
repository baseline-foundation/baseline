#!/usr/bin/env python3
"""
Run the Foundation's code analysers and write their results as SARIF (BL-SA-01).

    python3 tools/code_analysis.py            # write evidence/code-analysis.sarif.json
    python3 tools/code_analysis.py --check    # exit 1 if the committed results are not
                                              # what the analysers find in this code now

Two analysers cover the first-party code: Bandit for every tracked Python file, ShellCheck
for every tracked shell script. Every finding is kept in the SARIF log. A finding that has been reviewed
and accepted is marked suppressed there, with the reason, from
tools/code-analysis-triage.json; nothing is hidden at the source with an inline "nosec"
or "shellcheck disable" comment, which would drop the finding from the log so that no
one could see what was set aside or why.

--check runs in CI on every pull request. A change that introduces a new finding, fixes
one, or leaves a triage entry with nothing to match fails it until the results are
regenerated and the new finding is fixed or triaged, so the committed log always
describes the code beside it. Every result is compared in full (file, line, rule, level,
message and triage), together with a hash of .bandit, .shellcheckrc and the triage file,
so the log cannot be edited by hand to read better than the code. Moving code moves
line numbers, so a change to the analysed files means regenerating the log; that is the
point. Bandit ignores inline "# nosec" here, and a ShellCheck disable directive (in any
spelling), a second .shellcheckrc, any setting in .bandit, or any setting in .shellcheckrc
but disable=SC1091 fails the run.

A Dependabot update to an analyser changes the tool version in every result, so its pull
request fails this check until the log is regenerated with the new version.

The dates in the log are those of the run that wrote it. The log is regenerated with each
release; a release more than 30 days old shows BL-SA-01 as inconclusive (Protocol §3.7).

Not analysed: the Python inside heredocs in the shell check scripts (Bandit reads .py
files only) and the workflow files themselves.

Standard library only; the analysers come from tools/requirements-analysis.txt.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = "evidence/code-analysis.sarif.json"
TRIAGE = "tools/code-analysis-triage.json"
LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note",
         "error": "error", "warning": "warning", "info": "note", "style": "note"}


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def tracked(pattern: str) -> list[str]:
    out = subprocess.run(["git", "-c", "core.quotePath=false", "ls-files", "-z", "--", pattern],
                         cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return sorted(p for p in out.split("\0") if p)


def line_text(path: str, line: int) -> str:
    try:
        with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as fh:
            for n, text in enumerate(fh, 1):
                if n == line:
                    return text.strip()
    except OSError:
        pass
    return ""


def version(cmd: list[str], pick) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout
        return pick(out) or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def run_bandit():
    exe = shutil.which("bandit")
    if not exe:
        raise SystemExit("bandit is not installed: pip install -r tools/requirements-analysis.txt")
    start = now()
    # Every tracked Python file, not a directory walk: an untracked local file must not
    # change the results, and a .py added outside tools/ must not be skipped silently.
    # --ignore-nosec: an inline "# nosec" would otherwise drop a finding from the log.
    files = tracked("*.py")
    proc = subprocess.run([exe, "--ini", ".bandit", "--ignore-nosec", "-f", "json", "-q", *files],
                          cwd=ROOT, capture_output=True, text=True, timeout=600)
    end = now()
    ok = proc.returncode in (0, 1)
    results = []
    try:
        doc = json.loads(proc.stdout or "{}")
    except ValueError:
        doc, ok = {}, False
    errors = "; ".join(f"{e.get('filename')}: {e.get('reason')}" for e in doc.get("errors") or [])
    if errors:
        ok = False
    for r in doc.get("results", []):
        path = os.path.relpath(os.path.join(ROOT, r["filename"]), ROOT).replace(os.sep, "/")
        results.append({"rule": r["test_id"], "name": r.get("test_name", ""),
                        "level": LEVEL.get(r.get("issue_severity", ""), "warning"),
                        "message": f"{r['issue_text']} (severity {r.get('issue_severity', '').lower()}, "
                                   f"confidence {r.get('issue_confidence', '').lower()})",
                        "path": path, "line": r["line_number"]})
    ver = version([exe, "--version"], lambda o: (o.split() or [""])[1] if o.startswith("bandit") else "")
    return {"name": "Bandit", "version": ver, "uri": "https://bandit.readthedocs.io/",
            "start": start, "end": end, "ok": ok, "results": results,
            "error": (errors or (proc.stderr or "").strip()[-500:]) if not ok else ""}


def run_shellcheck():
    exe = shutil.which("shellcheck")
    if not exe:
        raise SystemExit("shellcheck is not installed: pip install -r tools/requirements-analysis.txt")
    start, ok, results, errors = now(), True, [], []
    # One file at a time: given several files at once, ShellCheck reads a variable in one
    # file as the same variable in another and reports findings that are not there.
    for path in tracked("*.sh"):
        proc = subprocess.run([exe, "-f", "json1", path], cwd=ROOT, capture_output=True,
                              text=True, timeout=300)
        if proc.returncode not in (0, 1):
            ok = False
            errors.append(f"{path}: {(proc.stderr or '').strip()[:200]}")
            continue
        try:
            comments = json.loads(proc.stdout or "{}").get("comments", [])
        except ValueError:
            ok = False
            errors.append(f"{path}: unreadable output")
            continue
        for c in comments:
            results.append({"rule": f"SC{c['code']}", "name": "",
                            "level": LEVEL.get(c.get("level", ""), "warning"),
                            "message": c["message"], "path": c["file"], "line": c["line"]})
    ver = version([exe, "--version"],
                  lambda o: next((l.split()[1] for l in o.splitlines() if l.startswith("version:")), ""))
    return {"name": "ShellCheck", "version": ver, "uri": "https://www.shellcheck.net/",
            "start": start, "end": now(), "ok": ok, "results": results, "error": "; ".join(errors)[:500]}


# ShellCheck's directive grammar is "# shellcheck key=value [key=value ...]", with any
# whitespace; disable= anywhere in such a comment drops findings.
DIRECTIVE = re.compile(r"^\s*#\s*shellcheck\s.*\bdisable\s*=", re.IGNORECASE)


def hidden_in_source() -> list[str]:
    """Ways to drop a finding from the log without a triage entry. Bandit is run with
    --ignore-nosec. ShellCheck has no such switch, so its disable directives are refused,
    and both configs are held to an allow-list: .bandit may hold no settings at all (the
    files are chosen here, every test runs at every level), and .shellcheckrc may only
    disable SC1091. Any other setting could exclude a file or a rule and still produce a
    log that reads "0 open"."""
    found = []
    for path in tracked("*.sh"):
        with open(os.path.join(ROOT, path), encoding="utf-8", errors="replace") as fh:
            for n, line in enumerate(fh, 1):
                if DIRECTIVE.match(line):
                    found.append(f"{path}:{n}: a ShellCheck disable directive; triage the finding instead")
    for path in tracked("*shellcheckrc"):
        if path != ".shellcheckrc":
            found.append(f"{path}: a second ShellCheck config; keep settings in the root .shellcheckrc")
    with open(os.path.join(ROOT, ".shellcheckrc"), encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            t = line.strip()
            if t and not t.startswith("#") and t.replace(" ", "") != "disable=SC1091":
                found.append(f".shellcheckrc:{n}: only 'disable=SC1091' is allowed here, not '{t}'")
    with open(os.path.join(ROOT, ".bandit"), encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            t = line.strip()
            if t and not t.startswith("#") and t != "[bandit]":
                found.append(f".bandit:{n}: no settings are allowed here ('{t}'); triage findings instead")
    return sorted(set(found))


def config_digest() -> str:
    """One hash over everything that decides what is found and what is set aside."""
    h = hashlib.sha256()
    for path in (".bandit", ".shellcheckrc", TRIAGE):
        with open(os.path.join(ROOT, path), "rb") as fh:
            h.update(path.encode() + b"\0" + fh.read() + b"\0")
    return h.hexdigest()


def load_triage() -> list[dict]:
    doc = json.load(open(os.path.join(ROOT, TRIAGE), encoding="utf-8"))
    entries = doc.get("entries", [])
    for e in entries:
        if not str(e.get("justification", "")).strip() or not e.get("tool") or not e.get("rule"):
            raise SystemExit(f"{TRIAGE}: every entry needs tool, rule and a justification: {e}")
        if not isinstance(e.get("count"), int) or e["count"] < 1:
            raise SystemExit(f"{TRIAGE}: every entry needs the number of findings it covers (count): {e}")
    return entries


def triage_for(tool: str, r: dict, text: str, entries: list[dict]):
    for i, e in enumerate(entries):
        if e["tool"] != tool or e["rule"] != r["rule"]:
            continue
        if e.get("path") and not fnmatch.fnmatchcase(r["path"], e["path"]):
            continue
        if e.get("text") and e["text"] not in text:
            continue
        return i, e
    return None, None


def build() -> tuple[dict, list[str]]:
    entries = load_triage()
    used = collections.Counter()
    runs, problems = [], []
    for tool in (run_bandit(), run_shellcheck()):
        if not tool["ok"]:
            problems.append(f"{tool['name']} did not complete: {tool['error'] or 'unknown error'}")
        rules, results = {}, []
        for r in sorted(tool["results"], key=lambda r: (r["path"], r["line"], r["rule"])):
            text = line_text(r["path"], r["line"])
            fp = hashlib.sha256(f"{tool['name']}|{r['rule']}|{r['path']}|{text}".encode()).hexdigest()[:32]
            rules.setdefault(r["rule"], {"id": r["rule"], "name": r["name"] or r["rule"]})
            res = {"ruleId": r["rule"], "level": r["level"], "message": {"text": r["message"]},
                   "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["path"]},
                                                       "region": {"startLine": r["line"]}}}],
                   "partialFingerprints": {"baselineLineText/v1": fp}}
            i, e = triage_for(tool["name"], r, text, entries)
            if e is not None:
                used[i] += 1
                res["suppressions"] = [{"kind": "external", "status": "accepted",
                                        "justification": e["justification"].strip()}]
            results.append(res)
        runs.append({"tool": {"driver": {"name": tool["name"], "version": tool["version"],
                                         "informationUri": tool["uri"],
                                         "rules": [rules[k] for k in sorted(rules)]}},
                     "invocations": [{"executionSuccessful": tool["ok"],
                                      "startTimeUtc": tool["start"], "endTimeUtc": tool["end"]}],
                     "results": results})
    for i, e in enumerate(entries):
        # The count makes a new finding under an existing reason visible: a reason written
        # for 44 calls does not silently cover a 45th.
        if used[i] != e["count"]:
            problems.append(f"triage entry {i} ({e['tool']} {e['rule']} {e.get('path', '')}) covers "
                            f"{used[i]} finding(s), not the {e['count']} it was reviewed for: review the "
                            f"difference and update the entry")
    problems += hidden_in_source()
    for run in runs:
        run["properties"] = {"configDigest": config_digest()}
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": runs}
    return sarif, problems


def summary(sarif: dict) -> collections.Counter:
    c = collections.Counter()
    for run in sarif.get("runs", []):
        d = run["tool"]["driver"]
        for r in run.get("results", []):
            sup = (r.get("suppressions") or [{}])[0].get("justification", "")
            loc = r["locations"][0]["physicalLocation"]
            c[(d["name"], d.get("version", ""), r["ruleId"], loc["artifactLocation"]["uri"],
               loc["region"]["startLine"], r.get("level"), r["message"]["text"],
               r["partialFingerprints"]["baselineLineText/v1"], sup,
               (run.get("properties") or {}).get("configDigest"))] += 1
    return c


def counts(sarif: dict) -> str:
    parts = []
    for run in sarif["runs"]:
        res = run["results"]
        sup = sum(1 for r in res if r.get("suppressions"))
        parts.append(f"{run['tool']['driver']['name']}: {len(res)} findings, {sup} triaged, {len(res) - sup} open")
    return "; ".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check", action="store_true",
                    help="compare a fresh analysis with the committed results instead of writing them")
    args = ap.parse_args()
    sarif, problems = build()
    if args.check:
        try:
            committed = json.load(open(os.path.join(ROOT, OUT), encoding="utf-8"))
        except (OSError, ValueError) as exc:
            print(f"FAIL: {OUT} cannot be read ({exc}); run python3 tools/code_analysis.py")
            return 1
        fresh, old = summary(sarif), summary(committed)
        added, gone = fresh - old, old - fresh
        for (tool, ver, rule, path, line, *_rest), n in sorted(added.items(), key=str):
            print(f"  now found: {tool} {ver} {rule} at {path}:{line}" + (f" ×{n}" if n > 1 else ""))
        for (tool, ver, rule, path, line, *_rest), n in sorted(gone.items(), key=str):
            print(f"  committed, not found now: {tool} {ver} {rule} at {path}:{line}" + (f" ×{n}" if n > 1 else ""))
        stamp = now()
        for run in committed.get("runs", []):
            for inv in run.get("invocations") or []:
                for key in ("startTimeUtc", "endTimeUtc"):
                    if str(inv.get(key, "")) > stamp:
                        problems.append(f"the committed {key} {inv.get(key)} is in the future")
        for p in problems:
            print(f"  {p}")
        if added or gone or problems:
            print(f"FAIL: {OUT} does not match what the analysers find now (every result is compared: "
                  f"file, line, rule, level, message, triage, and the analyser settings). Fix or triage "
                  f"new findings, then run python3 tools/code_analysis.py and commit the result.")
            return 1
        print(f"ok: {OUT} matches the code ({counts(sarif)})")
        return 0
    with open(os.path.join(ROOT, OUT), "w", encoding="utf-8") as fh:
        json.dump(sarif, fh, indent=1)
        fh.write("\n")
    print(f"wrote {OUT}: {counts(sarif)}")
    for p in problems:
        print(f"  {p}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
