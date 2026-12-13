#!/usr/bin/env python3
"""
Break the secret scanner one protection at a time; self-test gate 12 must fail on each.

    python3 tools/selftest_secret_mutations.py

Each mutation is applied to a scratch copy of tools/, never to this checkout. A gate nobody
has tried to fool is a claim: every mutation here is a way an earlier version of the secret
checks, or a reviewer of 0.7.4, made them pass without looking. Passing shows gate 12
catches these breakages, not that no other breakage exists.
"""
import os, re, shutil, subprocess, sys, tempfile

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = "tools/checks/_secret_scan.py"
mutations = [
    ("skip *.py", 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map")', 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map", ".py")'),
    ("skip *.json", 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map")', 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map", ".json")'),
    ("skip .env", 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map")', 'SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map", ".env")'),
    ("skip dotfiles", '    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES):', '    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES) or "/." in "/" + path:'),
    ("skip subdirectories", '    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES):', '    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES) or "/" in path:'),
    ("skip tests/", 'SKIP_PREFIXES = ("attestations/", "evidence/")', 'SKIP_PREFIXES = ("attestations/", "evidence/", "tests/")'),
    ("one AI provider only", 'AI_PROVIDERS = ("OPENAI", "ANTHROPIC",', 'AI_PROVIDERS = ("ANTHROPIC",) and ("ANTHROPIC",'),
    ("no binary detection", '    if b"\\x00" in blob[:8000]:\n        return None', '    if False:\n        return None'),
    ("miscount", '            searched += 1', '            searched += 2'),
    ("ignore merge conflicts", '            unmerged.add(path); continue', '            continue'),
    ("pass on empty scope", '''        print(f"INCONCLUSIVE: no tracked file was in scope''', '''        return 0\n        print(f"INCONCLUSIVE: no tracked file was in scope'''),
    ("whole-line excuse", '    shapes = SHAPES_GENERAL if kind == "general" else SHAPES_AI', '    shapes = SHAPES_GENERAL if kind == "general" else SHAPES_AI\n    if PLACEHOLDER.search(text):\n        return'),
    ("print the value", '({line[s:e][:4]}…)', '({line[s:e]})'),
    ("no UTF-16", '    if blob.startswith((b"\\xff\\xfe", b"\\xfe\\xff")):', '    if False:'),
    ("case-sensitive key header", '("private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----", re.I)),', '("private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----")),'),
    ("cat-file failure ignored", '''                print(f"INCONCLUSIVE: git could not read the staged content of {path}")
                return 2''', '''                continue'''),
]


def gate12() -> str:
    text = open(os.path.join(HOME, "tools", "selftest.sh"), encoding="utf-8").read()
    m = re.search(r'^step "12\..*?^PY$', text, re.S | re.M)
    if not m:
        sys.exit("  FAIL gate 12 not found in tools/selftest.sh")
    return m.group(0)


def main() -> int:
    gate = gate12()
    missed = []
    for label, old, new in mutations:
        with tempfile.TemporaryDirectory() as d:
            shutil.copytree(os.path.join(HOME, "tools"), os.path.join(d, "tools"))
            p = os.path.join(d, SCAN)
            t = open(p, encoding="utf-8").read()
            if t.count(old) != 1:
                missed.append(f"{label} (the code it breaks has changed; update the mutation)")
                continue
            open(p, "w", encoding="utf-8").write(t.replace(old, new))
            r = subprocess.run(["bash", "-c", "set -uo pipefail; fail=0; step(){ :; }\n" + gate + "\nexit $fail"],
                               cwd=d, capture_output=True, text=True)
            if r.returncode == 0:
                missed.append(label)
    if missed:
        print("\n".join("  FAIL gate 12 did not notice: " + m for m in missed))
        return 1
    print(f"  ok   all {len(mutations)} secret-scanner mutations caught by gate 12")
    return 0


if __name__ == "__main__":
    sys.exit(main())
