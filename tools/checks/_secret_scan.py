#!/usr/bin/env python3
"""
Search a git repository's committed and staged content for credentials.

    python3 _secret_scan.py general   # chk-no-secrets-in-repo
    python3 _secret_scan.py ai        # chk-ai-keys-not-in-source

Exit 0 pass, 1 fail, 2 inconclusive. Run from anywhere inside the repository; the whole
repository is searched, from its top level.

Why this is Python and not grep. Until 0.7.4 both checks were grep pipelines, and four
independent reviews of 0.7.4 kept finding ways they passed without looking: grep read a
pattern beginning "-----" as an option and the error was discarded; an unreadable or empty
file list searched nothing; one line in .gitattributes ("* binary") made git skip every
file; a merge conflict hid a file; a colour setting broke the output. This reads each
file's staged content itself (git cat-file), decides for itself what is binary, and
treats anything it could not read as inconclusive.

What it searches: the content of every tracked file as staged in the index (so a file
deleted or cleaned in the work tree is still searched), UTF-8 text and BOM-marked UTF-16.
Other bytes are read as UTF-8 with replacement, so Latin-1 text is searched too.
Not searched, stated rather than implied: binary files (a NUL byte in the first 8000 bytes,
judged here, not by .gitattributes), submodules, untracked and intent-to-add files, history
before the current index, and files skipped by rule — lock, sum, minified and map files,
attestations/, evidence/ and declared output paths. A repository with unmerged entries is
inconclusive: a conflicted file has no single staged content to search.

It never prints a credential it finds, only the file, line, kind and first four characters.
The same rules mask credentials in reports: tools/baseline-validate.py imports find().
"""
from __future__ import annotations

import os
import re
import subprocess
import sys

# ---------------------------------------------------------------------------- the rules

PLACEHOLDER = re.compile(
    r"EXAMPLE|PLACEHOLDER|CHANGE[-_]?ME|REDACTED|<[^>]*>|\$\{|\{\{|x{3,}|X{3,}|\*{3,}|"
    r"your[-_]|dummy|fake[-_]?(key|token|secret|password)",
    re.I,
)

# Provider shapes. Case-sensitive: real keys have a fixed case.
SHAPES_AI = [
    # OpenAI sk-, sk-proj-, sk-svcacct-, sk-admin-; Anthropic sk-ant-. A real key mixes
    # letters and digits; "sk-learn-compatible-estimators" does not, and is ignored below.
    ("AI provider key", re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}")),
    ("Google API key", re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])")),
]
SHAPES_GENERAL = SHAPES_AI + [
    ("private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----", re.I)),
    ("AWS access key id", re.compile(r"(?<![A-Z0-9])(AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])")),
    ("GitHub token", re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{30,}")),
    ("GitHub token", re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{40,}")),
    ("Slack token", re.compile(r"(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{20,}")),
    ("Stripe key", re.compile(r"(?<![A-Za-z0-9_])[sr]k_(live|test)_[A-Za-z0-9]{16,}")),
]

# name = value, name: value, "name": "value", name => value. The name may be quoted.
ASSIGN = re.compile(
    r"""(?P<name>[A-Za-z_][A-Za-z0-9_.\-]*)["']?\s*(?::|=>|=)\s*"""
    r"""(?:(?P<q>["'`])(?P<qv>[^"'`\n]*)(?P=q)|(?P<uv>[^\s"'`,;}\]\)]+))"""
)

AI_PROVIDERS = ("OPENAI", "ANTHROPIC", "CLAUDE", "COHERE", "MISTRAL", "HUGGINGFACE", "HF",
                "GEMINI", "GOOGLE_AI", "GOOGLE_GENAI", "GROQ", "TOGETHER", "REPLICATE",
                "PERPLEXITY", "DEEPSEEK", "XAI", "AZURE_OPENAI", "FIREWORKS", "VOYAGE")


def _words(name: str) -> list[str]:
    name = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)   # camelCase -> camel_Case
    return [w for w in re.split(r"[_.\-]+", name.lower()) if w]


def credential_name(name: str) -> bool:
    """A name whose last word says it holds a secret: DB_PASSWORD, client_secret, apiKey.
    token_type, secret_name, password_reset_path and tokenizer do not."""
    w = _words(name)
    if not w:
        return False
    last = w[-1]
    if last in ("password", "passwd", "pwd", "passphrase", "secret", "token", "apikey",
                "credential", "credentials"):
        return True
    if last == "key" and len(w) >= 2 and w[-2] in (
            "api", "secret", "private", "access", "auth", "client", "master", "signing",
            "encryption", "app", "service", "account", "license", "secret_access"):
        return True
    return False


def ai_name(name: str) -> bool:
    w = "_".join(_words(name)).upper()
    return any(w.startswith(p + "_") for p in AI_PROVIDERS) and credential_name(name)


IDENT = re.compile(r"^[a-z][a-z0-9]*([-_.#:/][a-z0-9]+)+$")         # bert-base-uncased-v2, pwd#module-pwd
WORDY = re.compile(r"^[A-Za-z_][A-Za-z_]*$")                         # encryptionFilePassword: a name, no digits
CONST = re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")                # SOME_CONSTANT
NOT_A_VALUE = re.compile(r"^(/|\./|\.\./|~/|https?://|\$|%|@|#|\{|\[|\(|<|file:|env:|vault:|"
                         r"arn:|secrets\.|process\.env|os\.environ|getenv)", re.I)


def secret_value(v: str) -> bool:
    """Does an assigned value look like a credential rather than a word, path or name?"""
    if len(v) < 12 or any(c.isspace() for c in v):
        return False
    if NOT_A_VALUE.match(v) or IDENT.match(v) or CONST.match(v) or WORDY.match(v) \
            or PLACEHOLDER.search(v) or re.search(r"%[sdr]|\{\}", v):
        return False
    if v.lower() in ("true", "false", "null", "none", "undefined"):
        return False
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 2


def key_like(token: str) -> bool:
    """A provider key mixes letters and digits and is not a hyphenated word."""
    body = token[3:] if token.startswith("sk-") else token
    return bool(re.search(r"[0-9]", body)) and bool(re.search(r"[A-Za-z]", body)) \
        and not IDENT.match(body)


UNQUOTED = re.compile(r"[A-Za-z0-9+/=_\-]{12,}")


def find(text: str, kind: str = "general"):
    """Yield (start, end, what) for each credential in one line of text."""
    shapes = SHAPES_GENERAL if kind == "general" else SHAPES_AI
    for what, rx in shapes:
        for m in rx.finditer(text):
            tok = m.group(0)
            if PLACEHOLDER.search(tok):
                continue
            if what == "AI provider key" and not key_like(tok):
                continue
            yield m.start(), m.end(), what
    for m in ASSIGN.finditer(text):
        name = m.group("name")
        named = ai_name(name) if kind == "ai" else credential_name(name)
        if not named:
            continue
        value = m.group("qv") if m.group("q") else m.group("uv")
        start = m.start("qv") if m.group("q") else m.start("uv")
        if not value or not secret_value(value):
            continue
        # An unquoted value is usually code (request.headers.get(...), self.token2), not a
        # literal. Count it only when it is a bare token that mixes letters and digits.
        if not m.group("q"):
            rest = text[m.end("uv"):].strip()
            if rest and not rest.startswith(("#", "//")):
                continue        # code continues after it: a type, an expression, an argument
            if not (UNQUOTED.fullmatch(value) and key_like(value)) or re.match(r"[A-Z][a-z]", value):
                continue        # a class or type name (Ed25519PrivateKey), not a literal
        yield start, start + len(value), "credential assigned to " + name


# ---------------------------------------------------------------------------- the scan

SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map")
SKIP_PREFIXES = ("attestations/", "evidence/")


def skipped_by_rule(path: str, output_paths: list[str]) -> bool:
    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES):
        return True
    for p in output_paths:
        p = p.rstrip("/")
        if p and (path == p or path.startswith(p + "/")):
            return True
    return False


def git(args, cwd, **kw):
    return subprocess.run(["git", "-c", "core.quotePath=false"] + args, cwd=cwd,
                          capture_output=True, **kw)


def decode(blob: bytes):
    if blob.startswith((b"\xff\xfe", b"\xfe\xff")):
        return blob.decode("utf-16", errors="replace")
    if b"\x00" in blob[:8000]:
        return None
    return blob.decode("utf-8", errors="replace")


def main() -> int:
    kind = sys.argv[1] if len(sys.argv) > 1 else "general"
    what = "candidate secrets" if kind == "general" else "AI provider credentials"
    r = git(["rev-parse", "--show-toplevel"], os.getcwd(), text=True)
    if r.returncode != 0:
        print("INCONCLUSIVE: not a git work tree"); return 2
    top = r.stdout.strip()
    output_paths = [p for p in os.environ.get("BASELINE_OUTPUT_PATHS", "").splitlines() if p]

    r = git(["ls-files", "-z", "-s"], top)
    if r.returncode != 0:
        print("INCONCLUSIVE: git could not list the tracked files"); return 2
    entries, unmerged, modules, by_rule = [], set(), 0, 0
    for rec in r.stdout.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.partition(b"\t")
        mode, sha, stage = meta.decode().split()
        path = path.decode("utf-8", errors="replace")
        if stage != "0":
            unmerged.add(path); continue
        if mode == "160000":
            modules += 1; continue
        if skipped_by_rule(path, output_paths):
            by_rule += 1; continue
        entries.append((sha, path))
    if unmerged:
        print(f"INCONCLUSIVE: {len(unmerged)} file(s) have unresolved merge conflicts, so there "
              f"is no single staged content to search: " + ", ".join(sorted(unmerged)[:5]))
        return 2
    if not entries:
        print(f"INCONCLUSIVE: no tracked file was in scope to search ({by_rule} skipped by rule, "
              f"{modules} submodule(s)) — searching nothing is not an absence of {what}")
        return 2

    proc = subprocess.Popen(["git", "cat-file", "--batch"], cwd=top, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    searched, binary, findings, paths_with_findings = 0, 0, [], set()
    try:
        for sha, path in entries:
            proc.stdin.write(sha.encode() + b"\n"); proc.stdin.flush()
            header = proc.stdout.readline().split()
            if len(header) != 3 or header[1] != b"blob":
                print(f"INCONCLUSIVE: git could not read the staged content of {path}")
                return 2
            blob = proc.stdout.read(int(header[2])); proc.stdout.read(1)
            text = decode(blob)
            if text is None:
                binary += 1; continue
            searched += 1
            for n, line in enumerate(text.splitlines(), 1):
                for s, e, found in find(line, kind):
                    findings.append(f"{path}:{n}: {found} ({line[s:e][:4]}…)")
                    paths_with_findings.add(path)
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        proc.wait()
    if proc.returncode not in (0, None):
        print("INCONCLUSIVE: git cat-file failed"); return 2
    if searched == 0:
        print(f"INCONCLUSIVE: every file in scope was binary ({binary}) — nothing was searched")
        return 2
    if findings:
        print("\n".join(findings))
        files = len(paths_with_findings)
        print(f"FAIL: {files} file(s) contain {what} (lines above; values not shown)")
        return 1
    print(f"PASS: no {what} in {searched} tracked file(s) searched; {binary} binary, "
          f"{by_rule} skipped by rule, {modules} submodule(s) not searched")
    return 0


if __name__ == "__main__":
    sys.exit(main())
