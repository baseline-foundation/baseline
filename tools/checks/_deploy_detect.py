#!/usr/bin/env python3
"""
Which CI definitions demonstrably deploy? Used by iac_present.sh (BL-CM-01).

    python3 _deploy_detect.py <pipeline-file>...      prints the files that deploy

A pipeline counts as declaring how the system is built and put onto its host only where a
command it actually runs deploys. "Actually runs" is the whole difficulty. Earlier
versions of this check got it wrong in both directions:

  - 0.7.3 and before grepped whole files, so a deploy command in a comment, a step name,
    an `echo`, or a job switched off with `if: false` counted.
  - The first rewrite (0.7.4 candidate) still matched a deploy tool's name anywhere in a
    command block, so `echo "kubectl apply ..."`, a `--dry-run`, a heredoc that is only
    data, or an `if:` written after `run:` still counted. An independent review found it.

So this reads the workflow's structure (jobs, steps and their `if:` conditions, in any key
order) and each command block as shell: comments removed, quoted strings kept whole,
heredoc bodies treated as data, and compound lines split into simple commands. A simple
command counts only when the command itself is a deploy tool, it is not a dry run, and
its target is not this machine. When in doubt it does not count: the caller then reports
inconclusive, which is the safe direction.

What counts is deliberately narrow, and every narrowing errs toward "does not count":

  - Only GitHub Actions workflows with a push trigger are read (branch filters such as
    branches-ignore are not evaluated, so a push trigger that matches no branch still
    counts -- a stated gap), and only those directly
    in .github/workflows/ (GitHub ignores subfolders). A job that needs a switched-off job
    is switched off; a step in a shell other than bash or sh does not count; a job's
    matrix is not expanded, so a job whose matrix is empty still counts -- a stated gap.
  - Only GitHub Actions workflows are read. Other CI systems' files are listed by the
    caller but never counted: their conditional syntax (GitLab `rules:`, Jenkins
    comments and stages) is not parsed here, and a guess would be a false pass.
  - A job or step with an `if:` counts only when the condition is one of a few forms that
    can be true on a push: a comparison of github.ref, github.ref_name or
    github.event_name with a quoted string, startsWith(github.ref, '...'), success() or
    always(), joined by &&. Anything else -- `false`, `!true`, `1 == 2`, a YAML alias --
    is treated as switched off.
  - Only commands at the top level of a step's script count. A deploy inside an if, case,
    loop or function body, or after a top-level `exit`, or behind `true ||` or
    `false &&`, does not.
  - Deploy commands are recognised in their plain forms (see command_deploys). A global
    option before the subcommand (`terraform -chdir=x apply`) or a wrapper (`npx`) is not
    recognised.

Standard library only. A file that cannot be read is reported on stderr and not counted.
"""

from __future__ import annotations

import re
import shlex
import sys

LOCAL_HOSTS = {"localhost", "::1", "0.0.0.0", ""}
NOT_A_RUN = {"echo", "printf", ":", "true", "false", "cat", "test", "[", "[[", "printenv",
             "export", "declare", "local", "read", "set", "unset", "which", "type"}
PREFIX_WORDS = {"then", "do", "else", "elif", "if", "while", "until", "!", "{", "(", "time",
                "sudo", "exec", "command", "nohup", "env"}
USES_DEPLOY = re.compile(r"(deploy-pages|ftp-deploy-action|actions-gh-pages|webapps-deploy"
                         r"|deploy-cloudrun|amazon-ecs-deploy)", re.I)
DRY_RUN = re.compile(r"^--dry-run(=.*)?$|^--plan$|^--check$|^--diff$")


# ---------------------------------------------------------------------------- workflow

def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _significant(line: str) -> bool:
    s = line.strip()
    return bool(s) and not s.startswith("#")


def _block(lines: list[str], start: int, parent_indent: int) -> int:
    """Index just past the block that begins after lines[start] and is indented deeper
    than parent_indent."""
    j = start + 1
    while j < len(lines):
        if _significant(lines[j]) and _indent(lines[j]) <= parent_indent:
            break
        j += 1
    return j


def _scalar(lines: list[str], i: int, key_indent: int, value: str) -> str:
    """The value of a key: inline, quoted, or a block scalar (| or >)."""
    value = value.strip()
    if re.fullmatch(r"[|>][+-]?\d*", value):
        end = _block(lines, i, key_indent)
        body = lines[i + 1:end]
        base = min((_indent(l) for l in body if l.strip()), default=0)
        return "\n".join(l[base:] for l in body)
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        inner = value[1:-1]
        return inner.replace("''", "'") if value[0] == "'" else inner.encode().decode("unicode_escape", "ignore")
    # A plain scalar may continue on more-indented lines.
    end = _block(lines, i, key_indent)
    more = [l.strip() for l in lines[i + 1:end] if _significant(l)]
    return " ".join([value] + more) if more else value


def _keys(lines: list[str], start: int, end: int, key_indent: int) -> dict[str, str]:
    """Keys at exactly key_indent within lines[start:end] -> their values."""
    out = {}
    for i in range(start, end):
        line = lines[i]
        if not _significant(line):
            continue
        body = line
        ind = _indent(line)
        if line.lstrip().startswith("- ") and ind + 2 == key_indent:
            body = " " * key_indent + line.lstrip()[2:]
            ind = key_indent
        if ind != key_indent:
            continue
        m = re.match(r"""\s*(["']?)([A-Za-z0-9_-]+)\1\s*:(.*)$""", body)
        if m:
            out[m.group(2)] = _scalar(lines, i, key_indent, m.group(3))
    return out


_SAFE_TERM = re.compile(
    r"""^\s*(?:(?:github\.(?:ref|ref_name|event_name)\s*(?:==|!=)\s*'[^']*')"""
    r"""|(?:startsWith\(\s*github\.ref\s*,\s*'[^']*'\s*\))"""
    r"""|(?:success\(\))|(?:always\(\)))\s*$""")


def _switched_off(cond: str | None) -> bool:
    """True unless the condition is absent or made only of recognised terms joined by &&."""
    if cond is None:
        return False
    c = cond.strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", c, re.S)
    if m:
        c = m.group(1)
    terms = c.split("&&")
    return not all(_SAFE_TERM.match(term) for term in terms)


def _triggers(text: str) -> set[str]:
    """Event names under the workflow's `on:` key, block or flow style. Empty if unreadable."""
    m = re.search(r"""^(?:on|"on"|'on'|true)\s*:[ \t]*(.*)$""", text, re.M)
    if not m:
        return set()
    inline = m.group(1).split("#", 1)[0].strip()
    if inline:
        return {x.strip().strip("'\"") for x in inline.strip("[]{}").split(",") if x.strip()}
    names, child = set(), None
    for line in text[m.end():].splitlines():
        if not _significant(line):
            continue
        ind = _indent(line)
        if ind == 0:
            break
        child = ind if child is None else child
        if ind == child:
            names.add(line.strip().split(":", 1)[0].lstrip("- ").strip("'\""))
    return names


SHELLS = {None, "bash", "sh", "bash -e {0}", "bash --noprofile --norc -eo pipefail {0}"}


def github_units(text: str) -> list[tuple[str, str]]:
    """(kind, payload) for every step that can run on a push: ('run', shell) or ('uses',
    action). A workflow that cannot be started by a push contributes nothing; nor does a
    job that is switched off, or that needs a job that is; nor a step in another shell."""
    if "push" not in _triggers(text):
        return []
    lines = text.splitlines()
    jobs_at = next((i for i, l in enumerate(lines)
                    if re.match(r"""^(["']?)jobs\1\s*:\s*$""", l)), None)
    if jobs_at is None:
        return []
    jobs_end = _block(lines, jobs_at, 0)
    job_indent = next((_indent(l) for l in lines[jobs_at + 1:jobs_end] if _significant(l)), None)
    if job_indent is None:
        return []
    # A workflow-wide default shell, under a top-level defaults: block.
    wf_shell = None
    top = next((i for i, l in enumerate(lines)
                if re.match(r"""^(["']?)defaults\1\s*:\s*$""", l)), None)
    if top is not None:
        m = re.search(r"^\s+shell:\s*(.+?)\s*$",
                      "\n".join(lines[top:_block(lines, top, 0)]), re.M)
        wf_shell = m.group(1).strip("'\"") if m else None
    jobs = {}                      # name -> (switched off, needs, units)
    i = jobs_at + 1
    while i < jobs_end:
        line = lines[i]
        if not (_significant(line) and _indent(line) == job_indent):
            i += 1
            continue
        name = line.strip().split(":", 1)[0].strip("'\"")
        job_end = _block(lines, i, job_indent)
        key_indent = next((_indent(l) for l in lines[i + 1:job_end] if _significant(l)), None)
        units, off, needs = [], True, []
        if key_indent is not None:
            jkeys = _keys(lines, i + 1, job_end, key_indent)
            off = _switched_off(jkeys.get("if"))
            needs = re.findall(r"[A-Za-z0-9_-]+", re.sub(r"(^|\s)-\s", " ", jkeys.get("needs", "")))
            # A default shell other than bash or sh for the whole job.
            dshell = re.search(r"^\s+shell:\s*(.+?)\s*$", "\n".join(lines[i:job_end]), re.M)
            job_shell = (dshell.group(1).strip("'\"") if dshell and "defaults" in jkeys
                         else wf_shell)
            steps_at = next((k for k in range(i + 1, job_end)
                             if _indent(lines[k]) == key_indent
                             and re.match(r"""\s*(["']?)steps\1\s*:\s*$""", lines[k])), None)
            if steps_at is not None:
                steps_end = _block(lines, steps_at, key_indent)
                k = steps_at + 1
                while k < steps_end:
                    l = lines[k]
                    if _significant(l) and l.lstrip().startswith("- "):
                        dash = _indent(l)
                        s_end = k + 1
                        while s_end < steps_end:
                            n = lines[s_end]
                            if _significant(n) and _indent(n) <= dash:
                                break
                            s_end += 1
                        skeys = _keys(lines, k, s_end, dash + 2)
                        shell = skeys.get("shell", job_shell)
                        if not _switched_off(skeys.get("if")):
                            if "run" in skeys and (shell.strip("'\"") if shell else None) in SHELLS:
                                units.append(("run", skeys["run"]))
                            if "uses" in skeys:
                                units.append(("uses", skeys["uses"]))
                        k = s_end
                    else:
                        k += 1
        jobs[name] = (off, needs, units)
        i = job_end
    # A job that needs a switched-off (or unknown) job is skipped by GitHub, unless its own
    # condition says otherwise -- which the recognised forms never do except always(),
    # treated here as skipped too: the safe direction.
    off = {n for n, (o, _, _) in jobs.items() if o}
    changed = True
    while changed:
        changed = False
        for n, (_, needs, _) in jobs.items():
            if n not in off and any(d in off or d not in jobs for d in needs):
                off.add(n)
                changed = True
    return [u for n, (_, _, units) in jobs.items() if n not in off for u in units]


# ---------------------------------------------------------------------------- shell

def logical_lines(script: str) -> list[tuple[str, str]]:
    """(command line, heredoc body) pairs. Comments are removed outside quotes, quoted
    strings and backslash continuations are joined, and a heredoc's body is attached to
    the line that opened it rather than read as commands."""
    out, buf, quote = [], [], None
    raw = script.split("\n")
    n = 0
    while n < len(raw):
        line = raw[n]
        k = 0
        while k < len(line):
            ch = line[k]
            if quote:
                if ch == "\\" and quote == '"' and k + 1 < len(line):
                    buf.append(line[k:k + 2]); k += 2; continue
                if ch == quote:
                    quote = None
                buf.append(ch)
            else:
                if ch in "\"'":
                    quote = ch
                elif ch == "#" and (k == 0 or line[k - 1] in " \t;&|("):
                    break
                buf.append(ch)
            k += 1
        n += 1
        text = "".join(buf)
        if quote:
            buf.append("\n"); continue
        if text.endswith("\\"):
            buf[-1:] = [" "]; continue
        if re.search(r"(&&|\|\||\|)\s*$", text) and n < len(raw):
            buf.append(" "); continue           # the command continues on the next line
        heredoc = ""
        m = re.search(r"<<-?\s*\\?(['\"]?)([A-Za-z_][A-Za-z0-9_.-]*)\1", text)
        if m:
            term, body = m.group(2), []
            while n < len(raw) and raw[n].strip() != term:
                body.append(raw[n]); n += 1
            n += 1
            heredoc = "\n".join(body)
        if text.strip():
            out.append((text, heredoc))
        buf = []
    return out


def simple_commands(line: str) -> list[tuple[str, list[str]]]:
    """Split one logical line on ; && || | & outside quotes. Returns (operator before it,
    words) for each part."""
    parts, ops, cur, quote = [], [";"], [], None
    k = 0
    while k < len(line):
        ch = line[k]
        if quote:
            if ch == "\\" and quote == '"' and k + 1 < len(line):
                cur.append(line[k:k + 2]); k += 2; continue
            if ch == quote:
                quote = None
            cur.append(ch)
        elif ch in "\"'":
            quote = ch; cur.append(ch)
        elif ch in ";|&":
            parts.append("".join(cur)); cur = []
            op = ch
            while k + 1 < len(line) and line[k + 1] in "|&":
                k += 1
                op += line[k]
            ops.append(op)
        else:
            cur.append(ch)
        k += 1
    parts.append("".join(cur))
    out = []
    for op, p in zip(ops, parts):
        p = re.sub(r"<<-?\s*\\?['\"]?[A-Za-z_][A-Za-z0-9_.-]*['\"]?", " ", p)
        try:
            words = shlex.split(p, posix=True)
        except ValueError:
            continue                                  # unparseable: does not count
        out.append((op, words))
    return out


OPENERS = {"if", "case", "while", "until", "for", "select", "{", "("}
CLOSERS = {"fi", "esac", "done", "}", ")"}


def _remote_host(target: str) -> str | None:
    """'user@host:path' or 'host:path' -> host; None when the word is not a remote spec."""
    if "://" in target:
        m = re.match(r"^[a-z]+://(?:[^@/]*@)?(\[[^\]]*\]|[^/:]*)", target, re.I)
        return m.group(1).strip("[]") if m else None
    m = re.match(r"^(?:[^@/\s]+@)?(\[[^\]]*\]|[A-Za-z0-9.$_{}-]+):", target)
    return m.group(1).strip("[]") if m else None


def _is_remote(target: str) -> bool:
    host = _remote_host(target)
    if host is None:
        return False
    host = host.lower()
    return not (host in LOCAL_HOSTS or host.startswith("127.") or host.startswith("localhost"))


def lftp_deploys(words: list[str], heredoc: str) -> bool:
    script = ""
    if "-c" in words and words.index("-c") + 1 < len(words):
        script = words[words.index("-c") + 1]
    elif heredoc and "-f" not in words:
        script = heredoc
    positional = [w for w in words[1:] if not w.startswith("-") and w != script]
    script = script.replace("\\\n", " ")
    opened_remote = any(re.match(r"^(ftps?|sftp|fish)://", w, re.I) and _is_remote(w)
                        for w in positional)
    mirrored = False
    for cmd in re.split(r"[;\n]", script):
        try:
            w = shlex.split(cmd)
        except ValueError:
            return False
        if not w:
            continue
        if w[0] == "open":
            urls = [x for x in w[1:] if "://" in x]
            if urls and all(re.match(r"^(ftps?|sftp|fish)://", u, re.I) and _is_remote(u)
                            for u in urls):
                opened_remote = True
            elif urls:
                return False                           # file:// or a local target
        if w[0] == "mirror" and ("-R" in w or "--reverse" in w):
            if any(DRY_RUN.match(x) for x in w):
                return False
            mirrored = True
    return opened_remote and mirrored


def command_deploys(words: list[str], heredoc: str) -> bool:
    tool = words[0].rsplit("/", 1)[-1]
    args = words[1:]
    if tool in NOT_A_RUN:
        return False
    if any(DRY_RUN.match(a) for a in args):
        return False
    a = " ".join(args)
    if tool == "lftp":
        return lftp_deploys(words, heredoc)
    if tool == "scp":
        return any(_is_remote(x) for x in args if not x.startswith("-"))
    if tool == "rsync":
        if any(re.match(r"^-[A-Za-z]*n[A-Za-z]*$", x) for x in args):
            return False                               # -n is rsync's dry run
        def daemon(x):
            m = re.match(r"^(?:[^@/\s\[]+@)?([^:/\s\[]+)::", x)
            return bool(m) and _is_remote(m.group(1) + ":")
        return any(_is_remote(x) or daemon(x) or x.startswith("rsync://") and _is_remote(x)
                   for x in args if not x.startswith("-"))
    if tool == "terraform":
        return bool(args) and args[0] == "apply"
    if tool == "kubectl":
        return bool(args) and args[0] in ("apply", "rollout", "set") and "--server-dry-run" not in args
    if tool == "helm":
        return bool(args) and args[0] in ("upgrade", "install")
    if tool == "aws":
        return bool(re.match(r"^(s3 sync|cloudformation deploy|ecs update-service|lambda update-function-code)", a))
    if tool == "gcloud":
        return bool(re.match(r"^(app|run|functions) deploy", a))
    if tool == "az":
        return bool(re.match(r"^webapp (deploy|up|deployment)", a))
    if tool == "docker":
        return bool(args) and args[0] == "push"
    if tool in ("serverless", "sls", "flyctl", "fly", "netlify", "vercel"):
        return bool(args) and (args[0] == "deploy" or "--prod" in args)
    return False


def shell_deploys(script: str) -> bool:
    """A deploy command at the top level of the script, reached unconditionally."""
    depth = 0
    for line, heredoc in logical_lines(script):
        prev_cmd = None
        for op, words in simple_commands(line):
            if not words:
                continue
            # Function definitions open a body that runs only if called.
            if re.match(r"^[A-Za-z_][A-Za-z0-9_-]*\(\)$", words[0]) or words[0] == "function":
                depth += 1
                words = [w for w in words[1:] if w not in ("{", "()")]
                prev_cmd = None
                continue
            skipped = (op == "||" and prev_cmd in ("true", ":")) or \
                      (op == "&&" and prev_cmd == "false")
            head = words[0]
            if head in CLOSERS:
                depth = max(0, depth - 1)
                prev_cmd = head
                continue
            if head in OPENERS:
                depth += 1
                prev_cmd = head
                continue
            if head in ("then", "do", "else", "elif"):
                words = words[1:]
                if not words:
                    continue
            while words and (words[0] in PREFIX_WORDS
                             or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0])):
                words = words[1:]
            if not words:
                continue
            if depth == 0 and not skipped:
                if words[0] in ("exit", "return"):
                    return False
                if command_deploys(words, heredoc):
                    return True
            prev_cmd = words[0]
    return False


def file_deploys(path: str, text: str) -> bool:
    # GitHub runs only workflows directly in .github/workflows/, never in a subfolder.
    if not re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", path):
        return False                     # not read: see the module docstring
    for kind, payload in github_units(text):
        if kind == "run" and shell_deploys(payload):
            return True
        if kind == "uses" and USES_DEPLOY.search(payload):
            return True
    return False


def main() -> int:
    for path in sys.argv[1:]:
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError as exc:
            print(f"_deploy_detect: cannot read {path}: {exc}", file=sys.stderr)
            continue
        if file_deploys(path, text):
            print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
