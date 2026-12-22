#!/usr/bin/env python3
"""
Search a git repository's committed and staged content for credentials.

    python3 _secret_scan.py general   # chk-no-secrets-in-repo
    python3 _secret_scan.py ai        # chk-ai-keys-not-in-source

Exit 0 pass, 1 fail, 2 inconclusive. Run from anywhere inside the repository; the whole
repository is searched, from its top level.

Why this is Python and not grep. Until 0.7.4 both checks were grep pipelines, and the
independent reviews of 0.7.4 kept finding ways they passed without looking: grep read a
pattern beginning "-----" as an option and the error was discarded; an unreadable or empty
file list searched nothing; one line in .gitattributes ("* binary") made git skip every
file; a merge conflict hid a file; a colour setting broke the output. This reads each
file's staged content itself (git cat-file, with replace objects off), decides for itself
what is binary, and treats anything it could not read as inconclusive.

What it searches: the content of every tracked file as staged in the index (so a file
deleted or cleaned in the work tree is still searched) — UTF-8, and UTF-16 or UTF-32 with a
byte-order mark. Other bytes are read as UTF-8 with replacement, so Latin-1 text is searched
too. Not searched, stated rather than implied: binary files (a NUL byte in the first 8000
bytes, judged here, not by .gitattributes), empty and intent-to-add files, submodules,
untracked files, history before the current index, and files skipped by rule — names ending
.lock, .sum, .min.js or .map, the top-level attestations/ and evidence/ folders, and declared
output paths. A repository
with unmerged entries is inconclusive: a conflicted file has no single staged content.

Not counted as a credential: a value that is a detection pattern (see regex_pattern), and in
a web page an unquoted value in JavaScript inside a script element (see script_lines).

It prints the file, line, kind and the first four characters of what it finds, never more.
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


def random_segment(v: str) -> bool:
    """True if some part of v, split at - _ . # : /, mixes letters and digits over 5+
    characters, as generated keys, UUIDs and hex tokens do and words and names do not."""
    for seg in re.split(r"[-_.#:/]+", v):
        if len(seg) >= 5 and re.search(r"[0-9]", seg) and re.search(r"[A-Za-z]", seg):
            return True
    return False


def key_like(body: str) -> bool:
    """A provider key body mixes letters and digits; "learn-compatible-estimators" does not."""
    return random_segment(body)


# Provider shapes. Case-sensitive except key headers: real keys have a fixed case.
SHAPES_AI = [
    # OpenAI sk-, sk-proj-, sk-svcacct-, sk-admin-; Anthropic sk-ant-; OpenRouter sk-or-.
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

# name = value, name: value, "name": "value", name => value. The name may be quoted. The
# lookbehind makes the engine start only at the beginning of a name, which keeps a long
# run of letters linear rather than quadratic; names and values are bounded for the same
# reason.
ASSIGN = re.compile(
    r"""(?<![A-Za-z0-9_.\-])(?P<name>[A-Za-z_][A-Za-z0-9_.\-]{0,80})["']?[ \t]*(?::|=>|=)[ \t]*"""
    r"""(?:(?P<q>["'`])(?P<qv>[^"'`\n]{0,500})(?P=q)|(?P<uv>[^\s"'`,;}\]\)]{1,500}))"""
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
    return last == "key" and len(w) >= 2 and w[-2] in (
        "api", "secret", "private", "access", "auth", "client", "master", "signing",
        "encryption", "app", "service", "account", "license")


def ai_name(name: str) -> bool:
    """A credential name that begins with an AI provider, in any case or style:
    OPENAI_API_KEY, openai_api_key, openAiApiKey, HuggingFaceToken."""
    if not credential_name(name):
        return False
    w = _words(name)
    for p in AI_PROVIDERS:
        target = p.lower().replace("_", "")
        for k in range(1, min(4, len(w)) + 1):
            if "".join(w[:k]) == target:
                return True
    return False


CONST = re.compile(r"^[A-Z][A-Z0-9]*(_[A-Z0-9]+)+$")              # SOME_CONSTANT
WORDY = re.compile(r"^[A-Za-z_]+$")                               # encryptionFilePassword
LOWER_WORDS = re.compile(r"^[a-z][a-z0-9]*([-_.#:/][a-z0-9]+)+$")  # bert-base-uncased-v2
NOT_A_VALUE = re.compile(r"^(\$\{|\$\(|%\(|\{\{|<%|https?://|file:|env:|vault:|arn:|"
                         r"secrets\.|process\.env|os\.environ|getenv)", re.I)
SHELL_VAR = re.compile(r"^\$([A-Z_][A-Z0-9_]*|[a-z_][a-z0-9_]*)$")  # $DB_PASSWORD, $password
FORMAT = re.compile(r"%[sdr]|\{\}|^\{[A-Za-z_][A-Za-z0-9_]*\}$")   # "%s", "{}", "{name}"
PATH = re.compile(r"^(\.{0,2}/|~/)[A-Za-z0-9._~\-]+(/[A-Za-z0-9._~\-]*)+$|^/[a-z0-9._\-]+$")


# A value that is a detection pattern, not a credential: a scanner's own rule such as
# 'github token' => '/gh[pousr]_[A-Za-z0-9]{30,}/' (reported by an adopter in 0.7.4).
#
# Two tests, both required. First, the value holds regular-expression syntax: two different
# constructs below, or one inside a regex delimiter (/…/, #…#, ~…~, optional flags).
# Delimiters alone are never enough, because base64 can begin and end with "/". Second, what
# is left once that syntax is taken out does not itself look like a credential: its letters
# and digits, run together, are fewer than 8 or do not mix letters and digits. Without the
# second test a password that merely contains pattern syntax, such as
# "C0rrect.Horse.+B4ttery[xyz]", was excused (found by the 0.7.5 review). The cost is that
# some patterns with long literal parts, such as "sk-ant-api03-[A-Za-z0-9_-]{93}", still
# count; a deviation covers those.
REGEX_CONSTRUCTS = [
    re.compile(r"\[[^\]]*[A-Za-z0-9]-[A-Za-z0-9][^\]]*\]"),   # a range class: [A-Za-z0-9]
    re.compile(r"\[[a-z]{3,}\]"),                               # a letter class: [pousr]
    re.compile(r"\\[dDsSwWbB]"),                               # \d \D \s \S \w \W \b \B
    re.compile(r"\{\d+(,\d*)?\}"),                             # {30} {30,} {8,64}
    re.compile(r"\(\?(?:[:=!]|<[=!])"),                           # (?: (?= (?! (?<= (?<!
    re.compile(r"\.[*+]\??"),                                    # .* .+ .*? .+?
]
DELIMITED = re.compile(r"^([/#~])(.+)\1[gimsuxyU]*$")


def regex_pattern(v: str) -> bool:
    n = sum(bool(rx.search(v)) for rx in REGEX_CONSTRUCTS)
    if not (n >= 2 or (n >= 1 and DELIMITED.match(v))):
        return False
    rest = v
    for rx in REGEX_CONSTRUCTS:
        rest = rx.sub("", rest)
    alnum = re.sub(r"[^A-Za-z0-9]", "", rest)
    return not (len(alnum) >= 8 and re.search(r"[A-Za-z]", alnum) and re.search(r"[0-9]", alnum))


# A short hash fingerprint with a length, e.g. "805309a500/108": the first characters of a
# SHA-256 and the length of the value it fingerprints, used to confirm a secret is set
# without storing it. Reported by an adopter as a false alarm in 0.7.5. Kept narrow: 8 to 12
# hex characters in one case, mixing letters and digits as a hash prefix does (or 10 to 12
# digits, as about one prefix in a hundred is), then a slash and a length of one to four
# digits. Anything longer is still treated as a credential.
FINGERPRINT = re.compile(r"^(?=[0-9a-f]*[a-f])(?=[0-9a-f]*[0-9])[0-9a-f]{8,12}/[0-9]{1,4}$|"
                         r"^(?=[0-9A-F]*[A-F])(?=[0-9A-F]*[0-9])[0-9A-F]{8,12}/[0-9]{1,4}$|"
                         r"^[0-9]{10,12}/[0-9]{1,4}$")


def secret_value(v: str, min_len: int = 12) -> bool:
    """Does an assigned value look like a credential rather than a word, path or name?"""
    if len(v) < min_len or any(c.isspace() for c in v):
        return False
    if FINGERPRINT.match(v):
        return False
    if regex_pattern(v):
        return False
    if PLACEHOLDER.search(v) or NOT_A_VALUE.match(v) or SHELL_VAR.match(v) or FORMAT.search(v):
        return False
    if CONST.match(v) or WORDY.match(v) or PATH.match(v):
        return False
    if LOWER_WORDS.match(v) and not random_segment(v):
        return False
    if v.lower() in ("true", "false", "null", "none", "undefined"):
        return False
    classes = sum(bool(re.search(p, v)) for p in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))
    return classes >= 2


# In source code an unquoted value is code — a variable, a call, a type annotation — so
# only quoted literals count there. In configuration, .env and shell files an unquoted
# value is a literal.
CODE_SUFFIXES = (".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt",
                 ".kts", ".go", ".rs", ".rb", ".php", ".cs", ".c", ".h", ".cc", ".cpp", ".hpp",
                 ".swift", ".scala", ".m", ".mm", ".dart", ".lua", ".r", ".pl", ".pm",
                 ".groovy", ".vue", ".svelte", ".ex", ".exs", ".clj", ".fs", ".vb", ".jl")


def merge(spans):
    """Merge overlapping (start, end, what) spans, keeping the first label."""
    out = []
    for s, e, w in sorted(spans):
        if out and s < out[-1][1]:
            ps, pe, pw = out[-1]
            out[-1] = (ps, max(pe, e), pw)
        else:
            out.append((s, e, w))
    return out


# Web pages: markup outside <script> is not code (an unquoted value there is a literal), but
# JavaScript inside a script element is, so `const token = ++counter;` in a page is a
# statement, not a credential (reported by an adopter in 0.7.4). The scan splits each line
# of a page into segments and marks only the JavaScript ones as code. It errs towards
# markup, where more values count: a comment, <style> and <textarea> content, a
# self-closing <script/>, a script whose type is not JavaScript (data, templates), an open
# tag not complete on one line, and "<script" inside an attribute value or after other text
# are all read as markup. (Reviews of 0.7.5 found each of these read as code at some point.)
HTML_SUFFIXES = (".html", ".htm", ".xhtml")
JS_TYPES = ("", "text/javascript", "application/javascript", "module", "text/ecmascript",
            "application/ecmascript", "application/x-javascript", "text/jsx", "text/babel")
# Where a tag may start: at the start of a line or after whitespace or ">". A "<script"
# inside an attribute value ('title="<script>"') or after other text is not a tag.
_AT_TAG = r"(?<![^\s>])"
_TAGS = re.compile(_AT_TAG + r"(?:<!--|<(script|textarea|style)(?=[\s/>]|$))", re.I)
# A complete script open tag on one line, quote-aware, so 'data-x="a>b"' does not end it.
_SCRIPT_OPEN = re.compile(r"""<script(?:\s+[^\s=>/"']+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>"']+))?)*\s*(/?)>""", re.I)
_ENDS = {
    "comment": re.compile(r"-->"),
    "textarea": re.compile(r"</textarea(?=[\s/>]|$)[^>]*>?", re.I),
    "style": re.compile(r"</style(?=[\s/>]|$)[^>]*>?", re.I),
    "js": re.compile(r"</script(?=[\s/>]|$)[^>]*>?", re.I),
    "data": re.compile(r"</script(?=[\s/>]|$)[^>]*>?", re.I),
}
_TYPE = re.compile(r"""(?<![\w-])type\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]*))""", re.I)


def _script_state(tag: str) -> str:
    t = _TYPE.search(tag)
    kind = next((g for g in t.groups() if g is not None), "") if t else ""
    kind = kind.split(";")[0].strip().lower()          # "text/javascript; charset=utf-8"
    return "js" if kind in JS_TYPES else "data"


def script_lines(lines):
    """Yield (line, segments) for a web page: segments are (start, end, is_code) and cover
    the line. Only JavaScript inside a script element whose open tag is complete on one
    line, not self-closing, and of a JavaScript type, is code. Anything else stays markup."""
    state = "markup"            # markup | comment | textarea | style | js | data
    for line in lines:
        segs, pos = [], 0
        while pos < len(line) or not segs:
            if state == "markup":
                m = _TAGS.search(line, pos)
                if not m:
                    segs.append((pos, len(line), False)); break
                name = (m.group(1) or "").lower()
                if not name:
                    segs.append((pos, m.end(), False)); state = "comment"; pos = m.end()
                elif name in ("textarea", "style"):
                    segs.append((pos, m.end(), False)); state = name; pos = m.end()
                else:
                    o = _SCRIPT_OPEN.match(line, m.start())
                    if not o:                                # incomplete tag: stays markup
                        segs.append((pos, m.end(), False)); pos = m.end()
                    else:
                        segs.append((pos, o.end(), False)); pos = o.end()
                        if not o.group(1):                   # not <script .../>
                            state = _script_state(o.group(0))
            else:
                m = _ENDS[state].search(line, pos)
                if not m:
                    segs.append((pos, len(line), state == "js")); break
                segs.append((pos, m.start(), state == "js"))
                segs.append((m.start(), m.end(), False))
                state = "markup"
                pos = m.end()
        yield line, [(a, b, c) for a, b, c in segs if b > a] or [(0, len(line), False)]


def find_segments(line: str, segments, kind: str, path: str):
    """find() over each segment of a web-page line, with spans in line positions."""
    out = []
    for a, b, code in segments:
        out += [(s + a, e + a, w) for s, e, w in find(line[a:b], kind, path, code=code)]
    return out


def find(text: str, kind: str = "general", path: str | None = None, report: bool = False,
         code: bool | None = None):
    """Return merged (start, end, what) spans of credentials in one line of text.

    path: the file the line comes from; in a source-code file only quoted values count.
    code: overrides what path says; the scan sets it for script inside a web page.
    report: masking a report rather than scanning a file. Check output is prose, not code,
    so an unquoted value counts even when text follows it, and from 8 characters."""
    spans = []
    shapes = SHAPES_GENERAL if kind == "general" else SHAPES_AI
    for what, rx in shapes:
        for m in rx.finditer(text):
            tok = m.group(0)
            if PLACEHOLDER.search(tok):
                continue
            if what == "AI provider key" and not key_like(tok[3:]):
                continue
            spans.append((m.start(), m.end(), what))
    if code is None:
        code = bool(path) and path.lower().endswith(CODE_SUFFIXES)
    min_len = 8 if report else 12
    for m in ASSIGN.finditer(text):
        name = m.group("name")
        if not (ai_name(name) if kind == "ai" else credential_name(name)):
            continue
        if m.group("q"):
            value, start = m.group("qv"), m.start("qv")
        else:
            if code and not report:
                continue
            value, start = m.group("uv"), m.start("uv")
            if not report:
                rest = text[m.end("uv"):].strip()
                if rest and not rest.startswith(("#", "//", ";")):
                    continue
        if not secret_value(value, min_len):
            continue
        spans.append((start, start + len(value), "credential assigned to " + name))
    return merge(spans)


# ---------------------------------------------------------------------------- the scan

SKIP_SUFFIXES = (".lock", ".sum", ".min.js", ".map")
SKIP_PREFIXES = ("attestations/", "evidence/")
EMPTY_BLOB = "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"


def skipped_by_rule(path: str, output_paths: list[str]) -> bool:
    if path.endswith(SKIP_SUFFIXES) or path.startswith(SKIP_PREFIXES):
        return True
    for p in output_paths:
        p = p.rstrip("/")
        if p and (path == p or path.startswith(p + "/")):
            return True
    return False


# Replace objects (refs/replace) would let a repository substitute a clean blob for one
# holding a key; they are switched off for every git call here.
GIT_ENV = {**os.environ, "GIT_NO_REPLACE_OBJECTS": "1"}


def git(args, cwd, **kw):
    return subprocess.run(["git", "--no-replace-objects", "-c", "core.quotePath=false"] + args,
                          cwd=cwd, capture_output=True, env=GIT_ENV, **kw)


def decode(blob: bytes):
    for bom, enc in ((b"\xff\xfe\x00\x00", "utf-32"), (b"\x00\x00\xfe\xff", "utf-32"),
                     (b"\xff\xfe", "utf-16"), (b"\xfe\xff", "utf-16")):
        if blob.startswith(bom):
            return blob.decode(enc, errors="replace")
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
    entries, unmerged, modules, by_rule, empty = [], set(), 0, 0, 0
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
        if sha == EMPTY_BLOB:
            empty += 1; continue
        entries.append((sha, path))
    if unmerged:
        print(f"INCONCLUSIVE: {len(unmerged)} file(s) have unresolved merge conflicts, so there "
              f"is no single staged content to search: " + ", ".join(sorted(unmerged)[:5]))
        return 2
    if not entries:
        print(f"INCONCLUSIVE: no tracked file was in scope to search ({by_rule} skipped by rule, "
              f"{empty} empty, {modules} submodule(s)) — searching nothing is not an absence of {what}")
        return 2

    proc = subprocess.Popen(["git", "--no-replace-objects", "cat-file", "--batch"], cwd=top,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=GIT_ENV)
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
            # split("\n"), not splitlines(): form feeds and other separators would shift
            # every line number after them.
            lines = [l.rstrip("\r") for l in text.split("\n")]
            if path.lower().endswith(HTML_SUFFIXES):
                tagged = script_lines(lines)
            else:
                tagged = ((l, None) for l in lines)
            for n, (line, segments) in enumerate(tagged, 1):
                hits = (find_segments(line, segments, kind, path) if segments is not None
                        else find(line, kind, path))
                for s, e, found in hits:
                    findings.append(f"{path}:{n}: {found} ({line[s:e][:4]}…)")
                    paths_with_findings.add(path)
    finally:
        try:
            proc.stdin.close()
        except OSError:      # git may already have exited; its exit code is checked below
            pass
        proc.wait()
    if proc.returncode not in (0, None):
        print("INCONCLUSIVE: git cat-file failed"); return 2
    if searched == 0:
        print(f"INCONCLUSIVE: every file in scope was binary ({binary}) — nothing was searched")
        return 2
    if findings:
        print("\n".join(findings))
        print(f"FAIL: {len(paths_with_findings)} file(s) contain {what} "
              f"(lines above; only the first four characters of each are shown)")
        return 1
    print(f"PASS: no {what} in {searched} tracked file(s) searched; {binary} binary, {empty} empty, "
          f"{by_rule} skipped by rule, {modules} submodule(s) not searched")
    return 0


if __name__ == "__main__":
    # Any crash is inconclusive, never a fail or a pass. A git that dies while the scan is
    # writing to it raises a broken pipe; until 0.8.1 that ended the script with Python's
    # exit 1, which reads as FAIL.
    try:
        code = main()
    except Exception as exc:  # noqa: BLE001 — the point is to catch everything
        sys.stdout.flush()
        print(f"INCONCLUSIVE: the scan stopped with an error ({type(exc).__name__}); nothing is concluded")
        code = 2
    sys.exit(code)
