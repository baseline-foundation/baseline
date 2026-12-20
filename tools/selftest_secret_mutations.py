#!/usr/bin/env python3
"""
Break the secret scanner one protection at a time; self-test gate 12 must fail on each.

    python3 tools/selftest_secret_mutations.py

Each mutation is applied to a scratch copy of tools/, never to this checkout. A gate nobody
has tried to fool is a claim: every mutation here is a way an earlier version of the secret
checks, or a reviewer of 0.7.4, made them pass without looking. Passing shows gate 12
catches these breakages, not that no other breakage exists.
"""
from __future__ import annotations
import os, re, shutil, subprocess, sys, tempfile

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = "tools/checks/_secret_scan.py"
# (label, [(old, new), ...]) — every pair is applied; each old text must occur exactly once.
mutations = [
    ("skip *.py", [('SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map")', 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map", ".py")')]),
    ("skip *.json", [('SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map")', 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map", ".json")')]),
    ("skip .env", [('SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map")', 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map", ".env")')]),
    ("skip dotfiles", [('    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES):', '    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES) or "/." in "/" + path:')]),
    ("skip subdirectories", [('    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES):', '    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES) or "/" in path:')]),
    ("skip tests/", [('SKIP_PREFIXES = ("attestations/", "evidence/")', 'SKIP_PREFIXES = ("attestations/", "evidence/", "tests/")')]),
    ("one AI provider only", [('AI_PROVIDERS = ("OPENAI", "ANTHROPIC",', 'AI_PROVIDERS = ("ANTHROPIC",) or ("OPENAI", "ANTHROPIC",')]),
    ("no GEMINI", [('"GEMINI", ', '')]),
    ("no camelCase names", [('    name = re.sub(r"([a-z0-9])([A-Z])", r"\\1_\\2", name)', '    name = name')]),
    ("no pwd, passphrase or credentials", [('    if last in ("password", "passwd", "pwd", "passphrase", "secret", "token", "apikey",\n                "credential", "credentials"):',
                                            '    if last in ("password", "passwd", "secret", "token", "apikey"):')]),
    ("no binary detection", [('    if b"\\x00" in blob[:8000]:\n        return None', '    if False:\n        return None')]),
    ("no UTF-16 big-endian", [('(b"\\xff\\xfe", "utf-16"), (b"\\xfe\\xff", "utf-16")):', '(b"\\xff\\xfe", "utf-16")):')]),
    ("no UTF-32", [('    for bom, enc in ((b"\\xff\\xfe\\x00\\x00", "utf-32"), (b"\\x00\\x00\\xfe\\xff", "utf-32"),\n', '    for bom, enc in (\n')]),
    ("first line only", [('for l in text.split("\\n")]', 'for l in text.split("\\n")[:1]]')]),
    ("first 8000 bytes only", [('            text = decode(blob)', '            text = decode(blob[:8000])')]),
    ("large files skipped", [('            text = decode(blob)', '            text = decode(blob) if len(blob) < 1_000_000 else None')]),
    ("splitlines line numbers", [('for l in text.split("\\n")]', 'for l in text.splitlines()]')]),
    ("miscount", [('            searched += 1', '            searched += 2')]),
    ("ignore merge conflicts", [('            unmerged.add(path); continue', '            continue')]),
    ("pass on empty scope", [('        print(f"INCONCLUSIVE: no tracked file was in scope', '        return 0\n        print(f"INCONCLUSIVE: no tracked file was in scope')]),
    ("cat-file failure ignored", [('                print(f"INCONCLUSIVE: git could not read the staged content of {path}")\n                return 2', '                continue')]),
    ("replace objects followed", [('GIT_ENV = {**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"}', 'GIT_ENV = dict(os.environ)'),
                                  ('["git", "--no-replace-objects", "cat-file", "--batch"]', '["git", "cat-file", "--batch"]')]),
    ("whole-line excuse", [('    shapes = SHAPES_GENERAL if kind == "general" else SHAPES_AI', '    shapes = SHAPES_GENERAL if kind == "general" else SHAPES_AI\n    if PLACEHOLDER.search(text):\n        return []')]),
    ("print the value", [('({line[s:e][:4]}…)', '({line[s:e]})')]),
    ("print twelve characters", [('({line[s:e][:4]}…)', '({line[s:e][:12]}…)')]),
    ("case-sensitive key header", [('("private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----", re.I)),',
                                    '("private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----")),')]),
    ("RSA, PKCS#8, encrypted and PGP headers only", [('r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----", re.I',
                                                      'r"-----BEGIN (RSA |ENCRYPTED |PGP )?PRIVATE KEY( BLOCK)?-----", re.I')]),
    ("no ASIA", [('(AKIA|ASIA)', '(AKIA)')]),
    ("no fine-grained GitHub tokens", [('    ("GitHub token", re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{40,}")),\n', '')]),
    ("Slack bot tokens only", [('xox[baprs]-', 'xoxb-')]),
    ("double quotes only", [('(?P<q>["\'`])', '(?P<q>["])')]),
    ("every file treated as code", [('        code = bool(path) and path.lower().endswith(CODE_SUFFIXES)', '        code = True')]),
    ("regex rule off", [('    if regex_pattern(v):\n        return False\n', '')]),
    ("a regex delimiter alone excuses a value", [('    if not (n >= 2 or (n >= 1 and DELIMITED.match(v))):', '    if not (n >= 2 or DELIMITED.match(v)):')]),
    ("one construct excuses a value", [('    if not (n >= 2 or (n >= 1 and DELIMITED.match(v))):', '    if not (n >= 1):')]),
    ("what is left of a pattern is not checked", [('    return not (len(alnum) >= 8 and', '    return True or not (len(alnum) >= 8 and')]),
    ("capitalised values ignored", [('    if CONST.match(v) or WORDY.match(v) or PATH.match(v):', '    if CONST.match(v) or WORDY.match(v) or PATH.match(v) or re.match(r"[A-Z][a-z]", v):')]),
    ("values starting $ ignored", [('    if PLACEHOLDER.search(v) or NOT_A_VALUE.match(v)', '    if v.startswith("$") or PLACEHOLDER.search(v) or NOT_A_VALUE.match(v)')]),
    ("UUIDs read as words", [('    if LOWER_WORDS.match(v) and not random_segment(v):', '    if LOWER_WORDS.match(v):')]),
    ("overlapping spans not merged", [('    return merge(spans)', '    return spans')]),
    ("report mode off", [('    min_len = 8 if report else 12', '    report = False\n    min_len = 12')]),
    ("web-page script not tracked", [('            if path.lower().endswith(HTML_SUFFIXES):', '            if False:')]),
    ("a whole web page treated as script", [('                    segs.append((pos, len(line), False)); break', '                    segs.append((pos, len(line), True)); break')]),
    ("a script element never closes", [('                segs.append((m.start(), m.end(), False))\n                state = "markup"', '                segs.append((m.start(), m.end(), False))\n                state = state')]),
    ("the scan's script marking ignored", [('    if code is None:\n        code = bool(path)', '    if True:\n        code = bool(path)')]),
    ("HTML comments not skipped", [('segs.append((pos, m.end(), False)); state = "comment"; pos = m.end()', 'segs.append((pos, m.end(), False)); state = "markup"; pos = m.end()')]),
    ("a self-closing script opens one", [('                        if not o.group(1):', '                        if True:')]),
    ("every script type is JavaScript", [('    return "js" if kind in JS_TYPES else "data"', '    return "js"')]),
    ("a charset parameter makes JavaScript data", [('    kind = kind.split(";")[0].strip().lower()', '    kind = kind.lower()')]),
    ("type found inside data-type", [('_TYPE = re.compile(r"""(?<![\\w-])type', '_TYPE = re.compile(r"""\\btype')]),
    ("textarea content not set apart", [('                elif name in ("textarea", "style"):', '                elif name in ("style",):')]),
    ("style content not set apart", [('                elif name in ("textarea", "style"):', '                elif name in ("textarea",):')]),
    ("a close tag needs its > on the same line", [('    "js": re.compile(r"</script(?=[\\s/>]|$)[^>]*>?", re.I),', '    "js": re.compile(r"</script\\s*>", re.I),')]),
    ("tags matched case-sensitively", [('<(script|textarea|style)(?=[\\s/>]|$))", re.I)', '<(script|textarea|style)(?=[\\s/>]|$))")')]),
    ("open tag not quote-aware", [('_SCRIPT_OPEN = re.compile(r"""<script(?:\\s+[^\\s=>/"\']+(?:\\s*=\\s*(?:"[^"]*"|\'[^\']*\'|[^\\s>"\']+))?)*\\s*(/?)>""", re.I)', '_SCRIPT_OPEN = re.compile(r"""<script[^>]*?(/?)>""", re.I)')]),
    ("a tag inside an attribute value", [('_AT_TAG = r"(?<![^\\s>])"', '_AT_TAG = r""')]),
    ("an incomplete open tag read as script", [('segs.append((pos, m.end(), False)); pos = m.end()\n                    else:', 'segs.append((pos, m.end(), False)); pos = m.end(); state = "js"\n                    else:')]),
    (".xhtml not read as a web page", [('HTML_SUFFIXES = (".html", ".htm", ".xhtml")', 'HTML_SUFFIXES = (".html", ".htm")')]),
]

def gate12() -> str:
    text = open(os.path.join(HOME, "tools", "selftest.sh"), encoding="utf-8").read()
    m = re.search(r'^step "12\..*?^PY$', text, re.S | re.M)
    if not m:
        sys.exit("  FAIL gate 12 not found in tools/selftest.sh")
    return m.group(0)


def run_one(gate: str, label: str, pairs) -> str | None:
    """Apply one mutation to a scratch copy of tools/ and run gate 12. Returns a problem or None."""
    with tempfile.TemporaryDirectory() as d:
        shutil.copytree(os.path.join(HOME, "tools"), os.path.join(d, "tools"))
        p = os.path.join(d, SCAN)
        t = open(p, encoding="utf-8").read()
        if any(t.count(old) != 1 for old, _ in pairs):
            return f"{label} (the code it breaks has changed; update the mutation)"
        for old, new in pairs:
            t = t.replace(old, new)
        open(p, "w", encoding="utf-8").write(t)
        r = subprocess.run(["bash", "-c", "set -uo pipefail; fail=0; step(){ :; }\n" + gate + "\nexit $fail"],
                           cwd=d, capture_output=True, text=True)
        return label if r.returncode == 0 else None


def main() -> int:
    from concurrent.futures import ThreadPoolExecutor
    gate = gate12()
    with ThreadPoolExecutor(max_workers=max(2, os.cpu_count() or 2)) as pool:
        results = list(pool.map(lambda m: run_one(gate, *m), mutations))
    missed = [r for r in results if r]
    if missed:
        print("\n".join("  FAIL gate 12 did not notice: " + m for m in missed))
        return 1
    print(f"  ok   all {len(mutations)} secret-scanner mutations caught by gate 12")
    return 0


if __name__ == "__main__":
    sys.exit(main())
