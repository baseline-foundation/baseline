#!/usr/bin/env python3
"""Gate 16: backup and restore work as DEPLOY.md says (BL-CP-01).

Built from a fresh repository holding this working tree, so it runs the same in a shallow
CI checkout. A published "origin" and a working clone of it are made; then:

- backup takes what origin publishes and nothing local: an unpushed commit and a local
  tag stay out, every published tag goes in, and the working clone's refs are untouched;
- restore, with no network where the machine allows it, rebuilds the site from the bundle
  alone (a file that exists only in the published history is in it; one that exists only
  in the working clone is not), to the digest of a direct build of the same commit;
- site.zip holds exactly the restored site, marker included;
- a tag restores to its own commit;
- verify passes a served copy and, with redirects refused, fails an address that only
  redirects to one;
- a damaged bundle, a non-empty folder and a bundle path inside the repository are refused.
"""

from __future__ import annotations

import hashlib
import http.server
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
GIT_ID = ["-c", "user.email=gate16@example.test", "-c", "user.name=gate16"]


def sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, timeout=600, **kw)


def ok(args, **kw):
    r = sh(args, **kw)
    if r.returncode != 0:
        raise RuntimeError(f"{' '.join(map(str, args))}: {(r.stdout + r.stderr).strip()[-400:]}")
    return r.stdout


def field(out: str, name: str) -> str:
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 2 and " ".join(parts[:len(name.split())]) == name:
            return parts[len(name.split())]
    return ""


def offline() -> list[str]:
    """A prefix that runs a command with no network at all, where the kernel allows it."""
    return ["unshare", "-rn"] if shutil.which("unshare") and sh(["unshare", "-rn", "true"]).returncode == 0 else []


def tree_digest(folder: pathlib.Path, skip: set[str]) -> dict:
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.rglob("*")) if p.is_file() and str(p.relative_to(folder)) not in skip}


# Content types as the host serves them (as in gate 9's real-HTTP test), and .htaccess
# never served.
TYPES = {".md": "text/plain", ".json": "application/json", ".svg": "image/svg+xml",
         ".html": "text/html", ".txt": "text/plain", "": "text/plain"}


def serve(folder: pathlib.Path, redirect_to: str | None = None):
    class Site(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if redirect_to:
                self.send_response(302)
                self.send_header("Location", redirect_to + self.path)
                self.end_headers()
                return
            rel = urllib.parse.unquote(self.path.split("?", 1)[0].lstrip("/"))
            path = folder / rel
            if rel == "" or rel.endswith("/"):
                path = path / "index.html"
            if rel == ".htaccess" or not path.is_file():
                self.send_response(404)
                self.end_headers()
                return
            body = path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", TYPES.get(path.suffix, "application/octet-stream"))
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


def main() -> int:
    problems = []
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="bl-gate16-"))
    servers = []
    try:
        # 1. A published history: this working tree in a fresh repository, two commits and
        #    two tags, the newer commit adding a file only the history has.
        pub = tmp / "pub"
        ok(["git", "init", "-q", "-b", "main", str(pub)])
        for p in ok(["git", "ls-files", "-z"], cwd=ROOT).split("\0"):
            if p and (ROOT / p).is_file():
                (pub / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / p, pub / p)
        ok(["git", "-C", str(pub), "add", "-A"])
        ok(["git", "-C", str(pub), *GIT_ID, "commit", "-q", "-m", "release one"])
        ok(["git", "-C", str(pub), "tag", "v0.0.1"])
        (pub / "gate16-published.txt").write_text("only in the published history\n")
        ok(["git", "-C", str(pub), "add", "-A"])
        ok(["git", "-C", str(pub), *GIT_ID, "commit", "-q", "-m", "release two"])
        ok(["git", "-C", str(pub), "tag", "v0.0.2"])
        v1 = ok(["git", "-C", str(pub), "rev-parse", "v0.0.1^{commit}"]).strip()
        v2 = ok(["git", "-C", str(pub), "rev-parse", "main"]).strip()
        origin = tmp / "origin.git"
        ok(["git", "clone", "-q", "--bare", str(pub), str(origin)])

        # 2. A working clone with things that are not published.
        wc = tmp / "wc"
        ok(["git", "clone", "-q", str(origin), str(wc)])
        (wc / "gate16-unpublished.txt").write_text("never pushed\n")
        ok(["git", "-C", str(wc), "add", "-A"])
        ok(["git", "-C", str(wc), *GIT_ID, "commit", "-q", "-m", "local only"])
        ok(["git", "-C", str(wc), "tag", "local-only"])
        local_main = ok(["git", "-C", str(wc), "rev-parse", "main"]).strip()
        script = wc / "tools" / "restore-rehearsal.sh"

        # 3. Backup.
        bundle = tmp / "backup.bundle"
        src_env = dict(os.environ, BASELINE_BACKUP_SOURCE=str(origin))
        r = sh(["bash", str(script), "backup", str(tmp / "wrong-source.bundle")])
        if r.returncode == 0:
            problems.append("backup ran from an origin that is not the published repository")
        out = ok(["bash", str(script), "backup", str(bundle)], env=src_env)
        heads = ok(["git", "-C", str(origin), "bundle", "list-heads", str(bundle)])
        refs = {line.split()[1]: line.split()[0] for line in heads.splitlines() if line.strip()}
        want = {"refs/heads/main": v2, "refs/tags/v0.0.1": None, "refs/tags/v0.0.2": None}
        if refs.get("refs/heads/main") != v2 or not set(want) <= set(refs):
            problems.append(f"backup does not hold published main and every tag: {sorted(refs)}")
        if "refs/tags/local-only" in refs or local_main in refs.values():
            problems.append("backup took a local tag or an unpushed commit")
        if ok(["git", "-C", str(wc), "rev-parse", "main"]).strip() != local_main:
            problems.append("backup moved the working clone's main")
        if field(out, "main") != v2:
            problems.append(f"backup reported main {field(out, 'main')}, published main is {v2}")
        r = sh(["bash", str(script), "backup", str(wc / "inside.bundle")], env=src_env)
        if r.returncode == 0 or (wc / "inside.bundle").exists():
            problems.append("backup wrote a bundle inside the repository")

        # 4. Restore from the bundle alone, from an unrelated folder, with no network.
        direct = tmp / "direct"
        ok(["bash", str(pub / "tools" / "build-site-bundle.sh"), str(direct)])
        want_digest = field(ok([sys.executable, str(pub / "tools" / "preflight-deploy.py"), str(direct)]).replace("=", " "),
                            "BUNDLE_DIGEST")
        work = tmp / "work"
        out = ok([*offline(), "bash", str(script), "restore", str(bundle), str(work)], cwd="/")
        site = work / "site"
        if field(out, "site digest") != want_digest or not want_digest:
            problems.append(f"restore digest {field(out, 'site digest')} is not the direct build's {want_digest}")
        if field(out, "restored main =") != v2:
            problems.append("restore did not check out published main")
        if not (site / "gate16-published.txt").is_file() or (site / "gate16-unpublished.txt").exists():
            problems.append("the restored site was not built from the bundle alone")
        marker = field(out, "marker")
        if len(marker) != 32 or (site / "restore-marker.txt").read_text().strip() != marker:
            problems.append("restore did not write the marker it printed")
        with zipfile.ZipFile(work / "site.zip") as z:
            unzipped = tmp / "unzipped"
            z.extractall(unzipped)
        if tree_digest(unzipped, set()) != tree_digest(site, set()):
            problems.append("site.zip does not hold exactly the restored site")

        # 5. A tag restores to its own commit.
        out = ok(["bash", str(script), "restore", str(bundle), str(tmp / "work-tag"), "v0.0.1"])
        if field(out, "restored v0.0.1 =") != v1:
            problems.append("restoring a tag did not check out the tagged commit")

        # 6. verify: a served copy passes; an address that only redirects to it does not.
        srv, copy_url = serve(site)
        servers.append(srv)
        r = sh(["bash", str(script), "verify", str(work), copy_url, "--retries", "1"])
        if r.returncode != 0:
            problems.append(f"verify failed a correctly served copy: {(r.stdout + r.stderr).strip()[-300:]}")
        srv2, redirect_url = serve(site, redirect_to=copy_url)
        servers.append(srv2)
        r = sh(["bash", str(script), "verify", str(work), redirect_url, "--retries", "1"])
        if r.returncode == 0:
            problems.append("verify passed an address that only redirects to the copy")

        # 7. Refusals.
        data = bytearray(bundle.read_bytes())
        data[len(data) // 2] ^= 0xFF
        damaged = tmp / "damaged.bundle"
        damaged.write_bytes(bytes(data))
        r = sh(["bash", str(script), "restore", str(damaged), str(tmp / "work-bad")])
        if r.returncode == 0 or (tmp / "work-bad" / "site").exists():
            problems.append("a damaged bundle was restored")
        r = sh(["bash", str(script), "restore", str(bundle), str(work)])
        if r.returncode == 0:
            problems.append("a restore into a non-empty folder was not refused")
    except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
        problems.append(f"the gate could not run: {exc}")
    finally:
        for s in servers:
            s.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)
    if problems:
        print("\n".join("  FAIL " + p for p in problems))
        return 1
    print("  ok   backup takes what is published and nothing local; restore rebuilds the site "
          "from the bundle alone, offline, to the same digest; verify refuses a redirect; "
          "damage and reuse are refused")
    return 0


if __name__ == "__main__":
    sys.exit(main())
