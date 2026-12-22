#!/usr/bin/env python3
"""Gate 16: the restore procedure works (BL-CP-01).

A backup bundle of this repository restores, with no network, to a site whose digest is
the one the deploy's preflight gives the same commit built directly; a damaged bundle is
refused before anything is built; and a restore never reuses a folder that already holds
a repository.
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "tools" / "restore-rehearsal.sh"


def sh(args, **kw):
    return subprocess.run(args, capture_output=True, text=True, timeout=600, **kw)


def digest_of(out: str) -> str:
    for line in out.splitlines():
        if "site digest" in line:
            return line.split("site digest", 1)[1].split()[0]
        if line.startswith("BUNDLE_DIGEST="):
            return line.split("=", 1)[1].strip()
    return ""


def main() -> int:
    problems = []
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="bl-gate16-"))
    try:
        # A committed snapshot of this working tree, so the test runs on uncommitted
        # changes too; the bundle is made the way `backup` makes it, from refs/heads/main.
        snap = tmp / "snap"
        sh(["git", "clone", "-q", "--no-hardlinks", str(ROOT), str(snap)]).check_returncode()
        for p in sh(["git", "ls-files", "-z"], cwd=ROOT).stdout.split("\0"):
            if p and (ROOT / p).is_file():
                (snap / p).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / p, snap / p)
        sh(["git", "-C", str(snap), "add", "-A"]).check_returncode()
        sh(["git", "-C", str(snap), "-c", "user.email=t@t", "-c", "user.name=t",
            "commit", "-q", "--allow-empty", "-m", "snapshot"]).check_returncode()
        sh(["git", "-C", str(snap), "update-ref", "refs/heads/main", "HEAD"]).check_returncode()
        bundle = tmp / "backup.bundle"
        sh(["git", "-C", str(snap), "bundle", "create", str(bundle), "main"]).check_returncode()

        # The same commit built directly, as CI would.
        direct = tmp / "direct"
        sh(["bash", str(snap / "tools" / "build-site-bundle.sh"), str(direct)]).check_returncode()
        want = digest_of(sh([sys.executable, str(snap / "tools" / "preflight-deploy.py"), str(direct)]).stdout)

        r = sh(["bash", str(SCRIPT), "restore", str(bundle), str(tmp / "work")],
               env=dict(os.environ, GIT_ALLOW_PROTOCOL="file"))
        got = digest_of(r.stdout)
        if r.returncode != 0 or not want or got != want:
            problems.append(f"restore: exit {r.returncode}, digest {got or 'none'}, expected {want or 'none'}; "
                            f"{(r.stdout + r.stderr).strip()[-300:]}")
        if not (tmp / "work" / "site.zip").is_file():
            problems.append("restore did not produce site.zip")

        r = sh(["bash", str(SCRIPT), "restore", str(bundle), str(tmp / "work")])
        if r.returncode == 0:
            problems.append("a second restore into a folder that already holds one was not refused")

        damaged = tmp / "damaged.bundle"
        data = bytearray(bundle.read_bytes())
        data[len(data) // 2] ^= 0xFF
        damaged.write_bytes(bytes(data))
        r = sh(["bash", str(SCRIPT), "restore", str(damaged), str(tmp / "work2")])
        if r.returncode == 0 or (tmp / "work2" / "site").exists():
            problems.append("a damaged bundle was restored")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if problems:
        print("\n".join("  FAIL " + p for p in problems))
        return 1
    print("  ok   a backup bundle restores offline to the same site digest as a direct build; "
          "a damaged bundle and a reused folder are refused")
    return 0


if __name__ == "__main__":
    sys.exit(main())
