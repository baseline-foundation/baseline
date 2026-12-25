"""Shared reading rules for checks that judge a record the organization keeps (0.10.0).

Imported by the policy, security plan and assessment checks. The rules are the security
event register's (0.9.0): a record too malformed to read is a failure, never inconclusive,
because an inconclusive result can be answered by attestation (Protocol §6.16); invisible
characters do not make a value; times carry a time-zone offset; a cited file is one the
repository has committed and not changed since.

Standard library only.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import subprocess
import sys
import time
import unicodedata
import urllib.parse

SKEW = dt.timedelta(minutes=5)
MAX_BYTES = 5 * 1024 * 1024
_HOST = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def fail_on_error(path: str) -> None:
    """Any error nothing else caught is a FAIL naming the file, never inconclusive."""
    def hook(kind, value, tb):
        print(f"FAIL: {path} could not be interpreted ({kind.__name__}: {value})")
        sys.exit(1)
    sys.excepthook = hook


def clean(v):
    """A string with invisible format characters removed and whitespace trimmed, or None."""
    if not isinstance(v, str):
        return None
    v = "".join(ch for ch in v if unicodedata.category(ch) != "Cf").strip()
    return v or None


def text(v, minimum: int = 1) -> bool:
    c = clean(v)
    return c is not None and len(c) >= minimum


def when(v):
    """An ISO 8601 time with an explicit offset, or None."""
    v = clean(v)
    if v is None:
        return None
    try:
        d = dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else None


def day(v):
    """A calendar date (YYYY-MM-DD), or a time with an offset (its UTC date), or None."""
    v2 = clean(v)
    if v2 is None:
        return None
    try:
        return dt.date.fromisoformat(v2)
    except ValueError:
        t = when(v2)
        return t.astimezone(dt.timezone.utc).date() if t else None


def now():
    return dt.datetime.now(dt.timezone.utc)


def _no_duplicate_keys(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise ValueError(f"the key {k!r} appears twice in one object; readers disagree on which counts")
        seen.add(k)
    return dict(pairs)


def load(path: str, shown: str | None = None):
    """The JSON document at path, refusing duplicate keys and anything over 5 MB.
    Prints FAIL (naming it as shown, never by an absolute path) and exits 1 if it cannot be read."""
    shown = shown or path
    try:
        if os.path.getsize(path) > MAX_BYTES:
            print(f"FAIL: {shown} is larger than {MAX_BYTES // (1024 * 1024)} MB"); sys.exit(1)
        with open(path, encoding="utf-8") as fh:
            return json.load(fh, object_pairs_hook=_no_duplicate_keys)
    except (OSError, ValueError, RecursionError) as e:
        print(f"FAIL: {shown} is not readable JSON ({type(e).__name__})"); sys.exit(1)


DEADLINE = None   # a time.monotonic() value a check may set, so its git calls end within its own budget


def git_timeout() -> float:
    """Seconds a git call may take: 60, or what is left before DEADLINE (at least 1)."""
    if DEADLINE is None:
        return 60
    return max(1.0, min(60.0, DEADLINE - time.monotonic()))


class Committed:
    """Whether a cited file is committed in the repository and unchanged since. If git cannot
    say, cited files are collected in .pending and the caller reports inconclusive only when
    nothing else failed."""

    def __init__(self, exclude: tuple = ()):
        self.root = os.path.realpath(".")
        self.exclude = {os.path.realpath(p) for p in exclude}
        self.pending: list[str] = []
        self.no_commits = False
        self.committed, self.changed, self.git, self.prefix = set(), set(), False, ""

        def git(*args):
            return subprocess.run(["git", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false", *args], capture_output=True,
                                  timeout=git_timeout())
        try:
            inside = git("rev-parse", "--is-inside-work-tree")
            if inside.returncode != 0 or inside.stdout.strip() != b"true":
                return                                   # no repository git will read: undecided
            if git("rev-parse", "--verify", "-q", "HEAD").returncode != 0:
                self.no_commits = True                   # a repository with nothing committed
                self.git = True
                return
            # Paths from the top of the repository, so a target in a subfolder compares like
            # with like: ls-tree and diff both list them that way with --full-name / by default.
            self.prefix = git("rev-parse", "--show-prefix").stdout.decode("utf-8", "surrogateescape").strip()

            def names(*args):
                out = git(*args)
                if out.returncode != 0:
                    raise subprocess.SubprocessError(out.stderr)
                return {p.decode("utf-8", "surrogateescape") for p in out.stdout.split(b"\0") if p}
            self.committed = names("ls-tree", "-r", "-z", "--full-name", "--name-only", "HEAD")
            self.changed = names("diff", "-z", "--name-only", "HEAD")
            self.git = True
        except (OSError, subprocess.SubprocessError):
            self.committed, self.changed, self.git = set(), set(), False

    def problem(self, ref, allow_https: bool = True):
        """None if ref is acceptable evidence; otherwise what is wrong with it."""
        raw = ref
        x = clean(ref)
        if x is None:
            return "an empty reference"
        if "\0" in x:
            return f"{x!r} contains a NUL character"
        if "://" in x:
            if not allow_https:
                return f"{x!r} is an address; a file in the repository is required"
            try:
                u = urllib.parse.urlsplit(x)
                u.port
            except ValueError:
                return f"{x!r} is not a valid address"
            host = u.hostname or ""
            if (u.scheme != "https" or u.username is not None or any(ch.isspace() for ch in raw)
                    or not _HOST.match(host.rstrip("."))):
                return f"{x!r} is not an https address with a real host name and no credentials"
            return None
        path = x.split("#", 1)[0]
        norm = os.path.normpath(path) if path else ""
        if not path or os.path.isabs(path) or ".." in path.split("/") or norm != path:
            return f"{x!r} is not a plain repository path (no leading ./, .., // or trailing /)"
        real = os.path.realpath(norm)
        rel = os.path.relpath(real, self.root)
        if (os.path.commonpath([self.root, real]) != self.root or rel.split(os.sep)[0] == ".git"
                or real in self.exclude or not os.path.isfile(real)):
            return f"{x!r} is not a file in this repository"
        if not self.git:
            self.pending.append(x)
            return None
        full = self.prefix + norm
        if self.no_commits or full not in self.committed or full in self.changed or not self._same_as_head(norm, full):
            return f"{x!r} is not a file committed in this repository, unchanged since"
        return None

    def _same_as_head(self, path: str, full: str) -> bool:
        """The file's contents hash to the blob committed at HEAD. git diff alone can be told to
        look away (update-index --skip-worktree or --assume-unchanged); this cannot."""
        try:
            def out(*args):
                r = subprocess.run(["git", "-c", "core.fsmonitor=false", *args], capture_output=True,
                                   timeout=git_timeout())
                return r.stdout.strip() if r.returncode == 0 else None
            work = out("hash-object", "--", path)
            head = out("rev-parse", f"HEAD:{full}")
            return work is not None and work == head
        except (OSError, subprocess.SubprocessError):
            return False

    def is_committed(self, path: str):
        """True if path (relative to the working directory) is committed and unchanged; False if not;
        None if git cannot say."""
        if not self.git:
            return None
        norm = os.path.normpath(path)
        full = self.prefix + norm
        return (not self.no_commits and full in self.committed and full not in self.changed
                and self._same_as_head(norm, full))


def _printable(x) -> str:
    """Text safe to print into a report: no C0 or C1 controls, line or paragraph separators, or
    format characters (bidirectional overrides); backticks turned into apostrophes; kept short."""
    import unicodedata
    t = re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+", " ", str(x))
    t = "".join(ch for ch in t if unicodedata.category(ch) != "Cf").replace("`", "'")
    return t if len(t) <= 300 else t[:297] + "..."


def finish(problems: list, pending: list, what: str, ok: str) -> None:
    """Print the verdict and exit: FAIL on any problem, INCONCLUSIVE only when the one thing
    left undecided is whether cited files are committed, otherwise PASS."""
    if problems:
        print(f"FAIL: {len(problems)} problem(s) in {what}:")
        for p in problems:
            print(f"  {p}")
        sys.exit(1)
    if pending:
        print(f"INCONCLUSIVE: git could not list the committed files, so {len(pending)} cited file(s) could not "
              f"be confirmed as committed; everything else in {what} passed:")
        for p in pending[:20]:
            print(f"  {_printable(p)}")
        sys.exit(2)
    print(f"PASS: {ok}")
    sys.exit(0)
