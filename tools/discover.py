#!/usr/bin/env python3
# baseline-toolkit-file: discovery (tools/discover.py skips copies of this file)
"""Discovery: what is in use in a system, read from its repository (Protocol 0.4.0 section 3.10).

    python3 tools/discover.py --target PATH [--scope FILE] [--out profile.json]

Reads catalog/discovery.json from this toolkit (never from the target) and inspects the target:
its committed files (git ls-files; a plain folder is walked instead, and the profile says so),
the package manifests it declares, its git history's authors and co-author trailers, and its
scope file. Each fact comes out true, false or unknown, with where it came from:

  answered   the scope file's "facts" entry, which a person wrote (it can override a detection,
             and the profile marks that it did)
  detected   a detector matched; the evidence names the path, line and detector, never the text
             it matched, so a secret on a matched line is not copied into the record
  derived    worked out from other facts (catalog/discovery.json says how)
  unknown    nothing was found and nobody has answered; never treated as false, it becomes a
             question if the answer would change which requirements apply

It reads the files git tracks, as they are in the working copy (staged and uncommitted edits
included); a folder with no tracked files is walked instead, and the profile says so.
Files are read with care for a target that may be hostile: symbolic links, submodules, files
over 2 MB, binary files, odd file names, anything outside the target and (when walking)
build, vendor and similar folders are skipped and counted, as is a manifest that cannot be
parsed; paths with '..' in them are never listed; regular expressions run line by line; no file
in the target is executed or imported, and git runs there with its file-system monitor off. Files identical to this
toolkit's own discovery catalog and code are skipped (they name every detector's pattern and
would otherwise match themselves), as are the scope file's output_paths and discovery_exclude.

Standard library only.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
try:
    import tomllib  # Python 3.11+
except ImportError:  # pragma: no cover - older Python reads every other manifest
    tomllib = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATALOG = os.path.join(ROOT, "catalog", "discovery.json")
MAX_BYTES = 2 * 1024 * 1024
MAX_FILES = 50000
MAX_EVIDENCE = 5
MAX_LINE = 20000
SAFE_NAME = re.compile(r"^[\w@./:+~-]{1,200}$")
GIT = ["git", "-c", "core.fsmonitor=false", "-c", "core.quotePath=false"]
MIN_REASON = 20
WALK_SKIP = {".git", ".venv", "venv", "__pycache__", ".tox", "dist", "build", ".terraform"}
# Third-party code copied into the repository: what it contains (an AGENTS.md, an SDK's API
# host) says nothing about the system itself, so it is skipped and counted, as the check scripts
# skip it. The system's own manifests outside these folders still name its dependencies.
VENDORED = {"vendor", "node_modules", "third_party"}
# The toolkit's own files that spell out every detector; a target holding an identical copy is
# not using any of what they name.
SELF_FILES = ("catalog/discovery.json", "catalog/applicability.json", "tools/discover.py",
              "tools/applicability.py", "tools/selftest_discovery.py")
SELF_NAMES = {f.rsplit("/", 1)[-1] for f in SELF_FILES}
# A copy of these files from any Baseline version, edited or not, names every pattern and would
# match itself. Each carries a marker near its top; a file with that name and marker is skipped
# and counted (the scope file can still name anything else in discovery_exclude).
SELF_MARKER = re.compile(rb'"(discovery|applicability)_version"|baseline-toolkit-file: discovery')


# ---------------------------------------------------------------- matching helpers

def _segments_match(pat: list[str], parts: list[str]) -> bool:
    """Glob segments against path segments: '**' is zero or more folders. Memoised, so no
    pattern a scope file supplies can make it backtrack exponentially."""
    memo: dict[tuple[int, int], bool] = {}

    def go(i: int, j: int) -> bool:
        key = (i, j)
        if key in memo:
            return memo[key]
        if i == len(pat):
            r = j == len(parts)
        elif pat[i] == "**":
            r = go(i + 1, j) or (j < len(parts) and go(i, j + 1))
        else:
            r = j < len(parts) and fnmatch.fnmatchcase(parts[j], pat[i]) and go(i + 1, j + 1)
        memo[key] = r
        return r

    return go(0, 0)


def glob_match(pattern: str, path: str) -> bool:
    """A path glob: ** crosses folders, * and ? do not; no slash means the top folder."""
    if len(pattern) > 400:
        return False
    return _segments_match([x for x in pattern.strip("/").split("/") if x != ""], path.split("/"))


def path_matches(path: str, patterns) -> bool:
    return any(glob_match(p, path) for p in patterns)


def norm_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def name_matches(name: str, patterns) -> bool:
    n = norm_name(name)
    for p in patterns:
        q = norm_name(p)
        if q.endswith("*"):
            if fnmatch.fnmatchcase(n, q):
                return True
        elif n == q:
            return True
    return False


# ---------------------------------------------------------------- reading the target

class Files:
    """The target's files, read once, safely."""

    def __init__(self, target: str, exclude, toolkit_root: str, include=()):
        self.target = os.path.realpath(target)
        self.include = [i.strip("/") for i in include if isinstance(i, str) and i.strip("/")]
        self.skipped = {"symlink": 0, "submodule": 0, "large": 0, "binary": 0, "outside": 0, "unreadable": 0,
                        "odd_name": 0, "excluded": 0, "toolkit_copy": 0, "over_limit": 0, "manifest_unread": 0,
                        "toml_unread": 0, "generated_folder": 0, "vendored": 0}
        self.note = ""
        self.exclude = [e for e in (exclude or []) if isinstance(e, str) and e]
        self._text: dict[str, list[str] | None] = {}
        self.source, paths = self._list()
        self_hashes = set()
        for rel in SELF_FILES:
            try:
                with open(os.path.join(toolkit_root, rel), "rb") as fh:
                    self_hashes.add(hashlib.sha256(fh.read()).hexdigest())
            except OSError:
                pass
        self.paths = []
        self.large_paths = []  # too large to read, but their names still count: a model file is usually large
        self.excluded_paths = []  # left out by discovery_exclude, so a warning can say what that hid
        for p in sorted(paths):
            if len(self.paths) >= MAX_FILES:
                self.skipped["over_limit"] += 1
                continue
            if any(ord(ch) < 32 or ch == "\x7f" for ch in p) or "`" in p or "|" in p:
                self.skipped["odd_name"] += 1
                continue
            if self._vendored(p):
                self.skipped["vendored"] += 1
                continue
            if self._excluded(p):
                self.skipped["excluded"] += 1
                self.excluded_paths.append(p)
                continue
            full = os.path.join(self.target, p)
            try:
                st = os.lstat(full)
            except OSError:
                self.skipped["unreadable"] += 1
                continue
            if os.path.islink(full):
                self.skipped["symlink"] += 1
                continue
            real = os.path.realpath(full)
            if os.path.commonpath([real, self.target]) != self.target:
                self.skipped["outside"] += 1
                continue
            if os.path.isdir(full):
                self.skipped["submodule"] += 1
                continue
            if not os.path.isfile(full):
                continue
            if st.st_size > MAX_BYTES:
                self.skipped["large"] += 1
                self.large_paths.append(p)
                continue
            if p.rsplit("/", 1)[-1] in SELF_NAMES:
                try:
                    with open(full, "rb") as fh:
                        data = fh.read()
                    if hashlib.sha256(data).hexdigest() in self_hashes or SELF_MARKER.search(data[:4096]):
                        self.skipped["toolkit_copy"] += 1
                        continue
                except OSError:
                    self.skipped["unreadable"] += 1
                    continue
            self.paths.append(p)

    def _vendored(self, p: str) -> bool:
        if not any(seg in VENDORED for seg in p.split("/")[:-1]):
            return False
        return not any(p == i or p.startswith(i + "/") for i in self.include)

    def _excluded(self, p: str) -> bool:
        for e in self.exclude:
            e = e.strip("/")
            if p == e or p.startswith(e + "/") or glob_match(e, p):
                return True
        return False

    def _list(self):
        try:
            out = subprocess.run([*GIT, "ls-files", "-z"], cwd=self.target, capture_output=True, timeout=120)
            inside = subprocess.run([*GIT, "rev-parse", "--is-inside-work-tree"], cwd=self.target,
                                    capture_output=True, text=True, timeout=60).stdout.strip()
            if out.returncode == 0 and inside == "true":
                names = [n for n in out.stdout.decode("utf-8", "replace").split("\0") if n]
                if names:
                    return "git", [n for n in names if ".." not in n.split("/")]
                # Inside a repository but nothing here is tracked (nothing committed yet, or an
                # untracked folder): read the folder rather than conclude it is empty.
                self.note = ("the folder is inside a git repository but none of its files are tracked, so its "
                             "files were read as they are on disk (build, vendor and similar folders excepted, "
                             "and counted)")
        except (OSError, subprocess.SubprocessError):
            pass
        found = []
        for dirpath, dirnames, filenames in os.walk(self.target, followlinks=False):
            rel = os.path.relpath(dirpath, self.target).replace(os.sep, "/")
            rel = "" if rel == "." else rel + "/"
            kept = []
            for d in sorted(dirnames):
                if d in WALK_SKIP:
                    if d != ".git":
                        self.skipped["generated_folder"] += 1
                elif d in VENDORED and not any((rel + d) == i or (rel + d).startswith(i + "/") or i.startswith(rel + d + "/")
                                               for i in self.include):
                    self.skipped["vendored"] += 1   # a whole folder, counted once
                else:
                    kept.append(d)
            dirnames[:] = kept
            for f in filenames:
                found.append(os.path.relpath(os.path.join(dirpath, f), self.target).replace(os.sep, "/"))
                if len(found) > 2 * MAX_FILES:
                    self.skipped["over_limit"] += 1
                    return "walk", found
        return "walk", found

    def lines(self, p: str):
        if p in self._text:
            return self._text[p]
        result = None
        try:
            with open(os.path.join(self.target, p), "rb") as fh:
                data = fh.read(MAX_BYTES + 1)
            if b"\0" in data[:8192]:
                self.skipped["binary"] += 1
            else:
                result = data.decode("utf-8-sig", "replace").splitlines()
        except OSError:
            self.skipped["unreadable"] += 1
        self._text[p] = result
        return result


# ---------------------------------------------------------------- package manifests

def _line_of(lines, name):
    for i, line in enumerate(lines, 1):
        if name in line:
            return i
    return 1


def manifest_deps(path: str, lines) -> list[tuple[str, int]] | None:
    """Package names a manifest declares, with the line each is on. Never executes anything.
    None means the manifest could not be read on this Python (a TOML file without tomllib)."""
    base = path.rsplit("/", 1)[-1]
    text = "\n".join(lines)
    names: list[str] = []
    if True:
        if base in ("package.json", "composer.json"):
            doc = json.loads(text)
            keys = (("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
                    if base == "package.json" else ("require", "require-dev"))
            for k in keys:
                if isinstance(doc.get(k), dict):
                    names += [n for n in doc[k] if isinstance(n, str)]
        elif base.endswith(".txt"):
            for line in lines:
                line = line.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = re.match(r"([A-Za-z0-9][A-Za-z0-9_.\-]*)", line)
                if m:
                    names.append(m.group(1))
        elif base == "libs.versions.toml":
            if tomllib is None:
                return None
            for v in (tomllib.loads(text).get("libraries") or {}).values():
                if isinstance(v, str):
                    g_a = ":".join(v.split(":")[:2])
                elif isinstance(v, dict):
                    g_a = v.get("module") or (f"{v.get('group')}:{v.get('name')}" if v.get("group") else "")
                else:
                    continue
                if g_a:
                    names += [g_a, g_a.split(":")[-1]]
        elif base in ("pyproject.toml", "Pipfile", "Cargo.toml"):
            if tomllib is None:
                return None
            doc = tomllib.loads(text)
            if base == "pyproject.toml":
                proj = doc.get("project") or {}
                specs = list(proj.get("dependencies") or [])
                for grp in (proj.get("optional-dependencies") or {}).values():
                    specs += list(grp or [])
                for grp in (doc.get("dependency-groups") or {}).values():
                    specs += [s for s in (grp or []) if isinstance(s, str)]
                for s in specs:
                    if isinstance(s, str):
                        m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)", s)
                        if m:
                            names.append(m.group(1))
                poetry = (doc.get("tool") or {}).get("poetry") or {}
                for k in ("dependencies", "dev-dependencies"):
                    names += list((poetry.get(k) or {}).keys())
                for grp in (poetry.get("group") or {}).values():
                    names += list(((grp or {}).get("dependencies") or {}).keys())
            elif base == "Pipfile":
                for k in ("packages", "dev-packages"):
                    names += list((doc.get(k) or {}).keys())
            else:
                for k in ("dependencies", "dev-dependencies", "build-dependencies"):
                    names += list((doc.get(k) or {}).keys())
        elif base == "setup.py":
            m = re.search(r"install_requires\s*=\s*\[(.*?)\]", text, re.S)
            if m:
                names += re.findall(r"""["']\s*([A-Za-z0-9][A-Za-z0-9_.\-]*)""", m.group(1))
        elif base == "setup.cfg":
            m = re.search(r"^install_requires\s*=\s*\n((?:[ \t]+\S.*\n?)+)", text, re.M)
            if m:
                names += re.findall(r"^[ \t]+([A-Za-z0-9][A-Za-z0-9_.\-]*)", m.group(1), re.M)
        elif base == "go.mod":
            block = False
            for line in lines:
                s = line.strip()
                if s.startswith("require ("):
                    block = True; continue
                if block and s == ")":
                    block = False; continue
                m = re.match(r"(?:require\s+)?([A-Za-z0-9][\w.\-/~]*\.[\w.\-/~]+)\s+v", s)
                if m and (block or s.startswith("require ")):
                    names.append(m.group(1))
        elif base == "Gemfile":
            names += re.findall(r"""^\s*gem\s+["']([^"']+)["']""", text, re.M)
        elif base == "Podfile":
            names += re.findall(r"""^\s*pod\s+["']([^"']+)["']""", text, re.M)
        elif base == "pom.xml":
            for g, a in re.findall(r"<dependency>\s*<groupId>\s*([^<\s]+)\s*</groupId>\s*<artifactId>\s*([^<\s]+)\s*</artifactId>", text):
                names += [f"{g}:{a}", a]
        elif base in ("build.gradle", "build.gradle.kts"):
            for g, a in re.findall(r"""(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*["']([\w.\-]+):([\w.\-]+)""", text):
                names += [f"{g}:{a}", a]
            for g, a in re.findall(r"""group\s*[:=]\s*["']([\w.\-]+)["']\s*,\s*name\s*[:=]\s*["']([\w.\-]+)["']""", text):
                names += [f"{g}:{a}", a]
        elif base.endswith(".csproj"):
            names += re.findall(r"""<PackageReference\s+Include\s*=\s*["']([^"']+)["']""", text)
        elif base == "packages.config":
            names += re.findall(r"""<package\s+id\s*=\s*["']([^"']+)["']""", text)
        elif base == "pubspec.yaml":
            section = None
            for line in lines:
                m = re.match(r"^(\w[\w_]*):\s*$", line)
                if m:
                    section = m.group(1); continue
                if section in ("dependencies", "dev_dependencies"):
                    m = re.match(r"^  ([a-z0-9_]+):", line)
                    if m:
                        names.append(m.group(1))
        elif base == "mix.exs":
            names += re.findall(r"\{:([a-z0-9_]+),", text)
        elif base == "Package.swift":
            names += [u.rsplit("/", 1)[-1].removesuffix(".git") for u in
                      re.findall(r"""\.package\s*\(\s*(?:name:\s*"[^"]*"\s*,\s*)?url:\s*"([^"]+)\"""", text)]
    seen, out = set(), []
    for n in names:
        if isinstance(n, str) and n and n not in seen:
            seen.add(n)
            out.append((n, _line_of(lines, n)))
    return out


MANIFESTS = ["**/package.json", "**/composer.json", "**/*requirements*.txt", "**/requirements/*.txt",
             "**/libs.versions.toml", "**/pyproject.toml", "**/Pipfile",
             "**/Cargo.toml", "**/setup.py", "**/setup.cfg", "**/go.mod", "**/Gemfile", "**/Podfile", "**/pom.xml",
             "**/build.gradle", "**/build.gradle.kts", "**/*.csproj", "**/packages.config", "**/pubspec.yaml",
             "**/mix.exs", "**/Package.swift"]


# ---------------------------------------------------------------- detectors

def json_pointer(doc, pointer):
    cur = doc
    for part in pointer.lstrip("/").split("/"):
        if not part:
            continue
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def git_authors(target: str, limit: int):
    """(commit, field, text) for each author and co-author trailer in the last `limit` commits."""
    try:
        # A target that is a folder inside a repository reads only the commits that touched it,
        # not the whole repository's history.
        prefix = subprocess.run([*GIT, "rev-parse", "--show-prefix"], cwd=target, capture_output=True,
                                text=True, timeout=60).stdout.strip()
        cmd = [*GIT, "log", "-n", str(int(limit)), "--format=%h%x1f%an <%ae>%x1f%B%x1e"] + (["--", "."] if prefix else [])
        out = subprocess.run(cmd, cwd=target, capture_output=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return []
    if out.returncode != 0:
        return []
    rows = []
    for rec in out.stdout.decode("utf-8", "replace").split("\x1e"):
        parts = rec.strip("\n").split("\x1f")
        if len(parts) < 3:
            continue
        sha, author, body = parts[0], parts[1], parts[2]
        rows.append((sha, "author", author))
        for line in body.splitlines():
            m = re.match(r"\s*co-authored-by:\s*(.+)", line, re.I)
            if m:
                rows.append((sha, "co-author trailer", m.group(1)))
    return rows


class Detector:
    def __init__(self, files: Files, scope: dict, target: str):
        self.files = files
        self.scope = scope or {}
        self.target = target
        self._deps = None
        self._authors: dict[int, list] = {}

    def deps(self):
        if self._deps is None:
            self._deps = []
            for p in self.files.paths:
                if path_matches(p, MANIFESTS):
                    lines = self.files.lines(p)
                    if lines is not None:
                        try:
                            found = manifest_deps(p, lines)
                        except Exception:  # malformed or hostile (deep nesting): counted, never silent
                            self.files.skipped["manifest_unread"] += 1
                            continue
                        if found is None:
                            # A TOML manifest on a Python without tomllib: counted, never silent.
                            self.files.skipped["toml_unread"] += 1
                            continue
                        self._deps += [(p, name, line) for name, line in found]
        return self._deps

    def run(self, det: dict) -> list[dict]:
        kind = det["kind"]
        hits: list[dict] = []
        if kind == "path":
            for p in self.files.paths + self.files.large_paths:
                if path_matches(p, det["patterns"]):
                    hits.append({"path": p})
        elif kind == "content":
            rx = re.compile(det["regex"])
            for p in self.files.paths:
                if not path_matches(p, det["files"]):
                    continue
                lines = self.files.lines(p)
                if not lines:
                    continue
                for i, line in enumerate(lines, 1):
                    if len(line) > MAX_LINE:
                        line = line[:MAX_LINE]
                    if rx.search(line):
                        hits.append({"path": p, "line": i})
                        break
        elif kind == "dependency":
            for p, name, line in self.deps():
                if name_matches(name, det["names"]):
                    hits.append({"path": p, "line": line, "package": name if SAFE_NAME.match(name) else "(name not shown)"})
        elif kind == "git_author":
            limit = int(det.get("max_commits", 500))
            if limit not in self._authors:
                self._authors[limit] = git_authors(self.target, limit)
            rx = re.compile(det["regex"])
            seen = set()
            for sha, field, text in self._authors[limit]:
                if sha in seen:
                    continue
                if rx.search(text):
                    seen.add(sha)
                    hits.append({"commit": sha, "field": field})
        elif kind == "scope":
            for ptr in det["pointers"]:
                v = json_pointer(self.scope, ptr)
                if v not in (None, "", [], {}):
                    hits.append({"scope": ptr})
        for h in hits:
            h["detector"] = det["id"]
        return hits


# ---------------------------------------------------------------- facts

def load_catalog(path: str = CATALOG) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def order_facts(facts: list[dict]) -> list[dict]:
    """Facts with the ones they are derived from first."""
    by_id = {f["id"]: f for f in facts}
    done, out, visiting = set(), [], set()

    def visit(f):
        if f["id"] in done:
            return
        if f["id"] in visiting:
            raise ValueError(f"facts derive from each other in a cycle at {f['id']}")
        visiting.add(f["id"])
        for src in f.get("derived_from") or []:
            if src in by_id:
                visit(by_id[src])
        visiting.discard(f["id"])
        done.add(f["id"])
        out.append(f)

    for f in facts:
        visit(f)
    return out


def derive_value(f: dict, source_values: dict):
    """A derived fact's value from its sources. "or": the fact is defined as any of its sources,
    so all false means false. "implies": a source being true implies it; false proves nothing."""
    vals = [source_values.get(x) for x in (f.get("derived_from") or [])]
    if not vals:
        return None
    if any(v is True for v in vals):
        return True
    if f.get("derived_mode", "or") == "or" and all(v is False for v in vals):
        return False
    return None


def rederive(profile_facts: dict, catalog: dict, values: dict, fixed: str | None = None) -> dict:
    """Values after a change to one fact (`fixed`, held as given), with every fact that follows
    from others worked out again (unless it was answered or detected, which a change elsewhere
    cannot alter)."""
    vals = dict(values)
    for f in order_facts(catalog["facts"]):
        r = profile_facts.get(f["id"]) or {}
        if f["id"] == fixed:
            continue
        if f.get("derived_from") and r.get("source") not in ("answered", "detected"):
            vals[f["id"]] = derive_value(f, vals)
    return vals


def read_answers(scope: dict, known: set[str]):
    answers, problems = {}, []
    raw = (scope or {}).get("facts")
    if raw is None:
        return answers, problems
    if not isinstance(raw, dict):
        return answers, ["the scope file's 'facts' is not an object; no answers were used"]
    for fid, a in sorted(raw.items()):
        if fid not in known:
            problems.append(f"facts.{fid}: not a fact Baseline knows; ignored")
            continue
        if not isinstance(a, dict) or not isinstance(a.get("value"), bool):
            problems.append(f"facts.{fid}: needs a true or false 'value'; ignored")
            continue
        reason = a.get("reason")
        if not isinstance(reason, str) or len(reason.strip()) < MIN_REASON:
            problems.append(f"facts.{fid}: needs a 'reason' of at least {MIN_REASON} characters; ignored")
            continue
        ans = {"value": a["value"], "reason": reason.strip()}
        if isinstance(a.get("answered_by"), str) and a["answered_by"].strip():
            ans["answered_by"] = a["answered_by"].strip()
        answers[fid] = ans
    return answers, problems


def history_state(target: str) -> str:
    """'full', 'shallow' (a clone made with --depth: most history is missing), or 'none'."""
    try:
        r = subprocess.run([*GIT, "rev-parse", "--is-shallow-repository"], cwd=target, capture_output=True,
                           text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return "none"
    if r.returncode != 0:
        return "none"
    return "shallow" if r.stdout.strip() == "true" else "full"


def discover(target: str, scope: dict | None = None, catalog: dict | None = None,
             toolkit_root: str = ROOT) -> dict:
    catalog = catalog or load_catalog(os.path.join(toolkit_root, "catalog", "discovery.json"))
    scope = scope if isinstance(scope, dict) else {}
    exclude = []
    for key in ("output_paths", "discovery_exclude"):
        v = scope.get(key)
        if isinstance(v, list):
            exclude += [x for x in v if isinstance(x, str)]
    include = [x for x in (scope.get("discovery_include") or []) if isinstance(x, str)] \
        if isinstance(scope.get("discovery_include"), list) else []
    files = Files(target, exclude, toolkit_root, include)
    det = Detector(files, scope, os.path.realpath(target))
    facts = order_facts(catalog["facts"])
    answers, problems = read_answers(scope, {f["id"] for f in facts})
    out: dict[str, dict] = {}
    for f in facts:
        hits = []
        for d in f.get("detect") or []:
            hits += det.run(d)
        hint_hits = []
        for d in f.get("hints") or []:
            hint_hits += det.run(d)
        row = {"title": f["title"]}
        detected = bool(hits)
        srcs = f.get("derived_from") or []
        derived = derive_value(f, {x: out[x]["value"] for x in srcs if x in out})
        found = True if detected else derived
        if f["id"] in answers:
            a = answers[f["id"]]
            row.update({"value": a["value"], "source": "answered", "answer": a})
            if found is None and a["value"] is False and hint_hits:
                # Nothing decides the fact, but something found suggests it may be true. The answer stands,
                # and the record keeps what was found beside it, so a reader can see what the answer overrode.
                row["overrides"] = {"found": None, "how": "hinted"}
                problems.append(f"facts.{f['id']}: answered false, but discovery found signs that it may be "
                                f"true ({', '.join(h['path'] for h in hint_hits[:3])}); the answer is used and "
                                f"the report marks it")
            if found is not None and found != a["value"]:
                # The answer contradicts what was found, or what follows from other facts. It
                # stands (a person may know better), but the record says so plainly.
                how = "detected" if detected else "derived"
                row["overrides"] = {"found": found, "how": how}
                problems.append(f"facts.{f['id']}: answered {str(a['value']).lower()}, but discovery "
                                f"{'found' if how == 'detected' else 'worked out'} {str(found).lower()}; "
                                f"the answer is used and the report marks it")
        elif detected:
            row.update({"value": True, "source": "detected"})
        elif derived is not None:
            row.update({"value": derived, "source": "derived",
                        "note": f.get("derived_reason", "") if derived else
                        "every fact it is derived from is false"})
        else:
            row.update({"value": None, "source": "unknown"})
        if srcs:
            row["derived_from"] = srcs
        if hits:
            row["evidence"] = hits[:MAX_EVIDENCE]
            row["evidence_count"] = len(hits)
        if hint_hits:
            row["hints"] = hint_hits[:MAX_EVIDENCE]
        out[f["id"]] = row
    # discovery_exclude is for folders that are not the system. Leaving out the system's own source code hides
    # what discovery would otherwise see, so the record says what was left out.
    code_fact = next((f for f in catalog["facts"] if f["id"] == "code.present"), {})
    code_patterns = [p for d in code_fact.get("detect") or [] if d.get("kind") == "path" for p in d["patterns"]]
    asked = [e.strip("/") for e in (scope.get("discovery_exclude") or []) if isinstance(e, str)] \
        if isinstance(scope.get("discovery_exclude"), list) else []
    hidden = [p for p in files.excluded_paths if path_matches(p, code_patterns)
              and any(p == e or p.startswith(e + "/") or glob_match(e, p) for e in asked)]
    if hidden:
        problems.append(f"discovery_exclude leaves out {len(hidden)} source file(s), for example "
                        f"{', '.join(hidden[:3])}: discovery cannot see what they use, so facts they would "
                        f"decide stay unknown or rest on answers")
    # Report facts in catalog order, not dependency order.
    ordered = {f["id"]: out[f["id"]] for f in catalog["facts"]}
    history = history_state(os.path.realpath(target))
    return {
        "discovery_version": catalog.get("discovery_version"),
        "file_source": files.source,
        **({"file_note": files.note} if files.note else {}),
        "files_examined": len(files.paths),
        "history": history,
        **({"history_note": "the repository is a shallow clone, so most of its history was not read and "
                            "commits by AI agents may not be seen; fetch the full history (for example "
                            "fetch-depth: 0 in actions/checkout) before running"} if history == "shallow" else
           {"history_note": "no git history could be read (not a repository, or git refused it), so commits "
                            "by AI agents cannot be seen" + ("" if "ai.agent_operations" in answers else
                                                             "; answer ai.agent_operations in the scope file")}
           if history == "none" else
           {"history_note": "these files are not yet committed, so none of their history can be read; commits "
                            "by AI agents will be seen once there are some"} if files.source == "walk" else {}),
        "skipped": {k: v for k, v in files.skipped.items() if v},
        "excluded_paths": sorted(set(files.exclude)),
        **({"included_paths": sorted(set(files.include))} if files.include else {}),
        "facts": ordered,
        "problems": problems,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--target", default=".")
    ap.add_argument("--scope", default=None)
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    scope = {}
    path = args.scope or os.path.join(args.target, "baseline-scope.json")
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as fh:
                scope = json.load(fh)
        except (OSError, ValueError) as exc:
            print(f"warning: scope file not read ({exc})", file=sys.stderr)
    prof = discover(args.target, scope)
    text = json.dumps(prof, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        sys.stdout.write(text)
    for fid, r in prof["facts"].items():
        print(f"  {fid:34} {str(r['value']).lower():7} {r['source']}", file=sys.stderr)
    for p in prof["problems"]:
        print(f"  problem: {p}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
