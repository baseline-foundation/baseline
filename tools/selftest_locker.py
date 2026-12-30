#!/usr/bin/env python3
"""Self-test gate 31: the evidence locker (Protocol §3.12).

Proves that tools/evidence_add.py strips hidden metadata from pictures, refuses what it should, and records each
piece with its hash; that the validator holds an attestation to the exact pieces it cites (a changed, missing,
expired or unknown piece turns a yes into inconclusive, a "no" stays a no, and a piece held privately counts
with its hash recorded); and that the GitHub collector writes what it read with how it read it. Each guard is
then broken on purpose (a mutation) to show this gate catches it.
"""
from __future__ import annotations

import datetime as dt
import contextlib
import importlib.util
import io
import json
import os
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import selftest_clock  # noqa: E402

selftest_clock.steady_day()
import evidence_add as ea  # noqa: E402


def load_validator():
    spec = importlib.util.spec_from_file_location("bv", os.path.join(HERE, "baseline-validate.py"))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


V = load_validator()
TODAY = dt.datetime.now(dt.timezone.utc).date()
problems: list[str] = []
count = 0


def expect(label, got, want):
    global count
    count += 1
    if got != want:
        problems.append(f"{label}: got {got!r}, expected {want!r}")


def png(extra_chunks=()):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00\xff\x00\x00")
    body = [chunk(b"IHDR", ihdr)] + [chunk(t, d) for t, d in extra_chunks] + [chunk(b"IDAT", idat), chunk(b"IEND", b"")]
    return ea.PNG_SIG + b"".join(body)


def jpeg_with_exif():
    exif = b"Exif\x00\x00" + b"GPS 36.1 -87.3 iPhone"
    app1 = b"\xff\xe1" + struct.pack(">H", len(exif) + 2) + exif
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    com = b"\xff\xfe" + struct.pack(">H", 9) + b"secret!"
    return b"\xff\xd8" + app0 + app1 + com + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00" + b"\x12\x34" + b"\xff\xd9"


def git(d, *a):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=d, check=True, capture_output=True)


def repo():
    d = tempfile.mkdtemp(prefix="bl-gate31-")
    git(d, "init", "-q")
    with open(os.path.join(d, "README.md"), "w") as fh:
        fh.write("fixture\n")
    return d


def commit(d):
    git(d, "add", "-A")
    git(d, "commit", "-qm", "fixture", "--allow-empty")


def src(d, name, data):
    p = os.path.join(d, "..", os.path.basename(d) + "-in-" + name)
    with open(p, "wb") as fh:
        fh.write(data)
    return p


def attest(d, answer, cites):
    os.makedirs(os.path.join(d, "attestations"), exist_ok=True)
    with open(os.path.join(d, "attestations", "chk-x.json"), "w") as fh:
        json.dump({"check": "chk-x", "answer": answer, "attested_by": "Maintainer", "attested_on": TODAY.isoformat(),
                   "attester_kind": "human", "evidence": cites}, fh)


def status(d):
    st, ev, _, _ = V.read_attestation({"id": "chk-x", "evidence": {}}, d)
    return st, (ev[0].get("artifacts") if ev and isinstance(ev[0], dict) else None)


def run(quiet=False):
    # 1. pictures lose their hidden metadata; the picture itself is kept
    d = repo()
    it = ea.add(src(d, "a.png", png([(b"tEXt", b"Author\x00someone"), (b"eXIf", b"GPS")])), ["chk-x"],
                "Org settings page", None, 90, "maintainer", None, d, captured_by_kind="human")
    data = open(os.path.join(d, it["file"]), "rb").read()
    expect("png text and EXIF chunks removed", sorted(it["metadata_removed"]), ["eXIf", "tEXt"])
    expect("png still a picture", data.startswith(ea.PNG_SIG) and b"IDAT" in data and b"someone" not in data, True)
    expect("png kind defaults to screenshot", it["kind"], "screenshot")
    expect("png hash is of the stripped bytes", it["sha256"], __import__("hashlib").sha256(data).hexdigest())
    it2 = ea.add(src(d, "b.jpg", jpeg_with_exif()), ["chk-x"], "A JPEG", None, 90, "maintainer", None, d, captured_by_kind="human")
    jd = open(os.path.join(d, it2["file"]), "rb").read()
    expect("jpeg EXIF and comment removed", (b"GPS" in jd, b"secret!" in jd, sorted(it2["metadata_removed"])),
           (False, False, ["APP1", "COM"]))
    expect("jpeg keeps JFIF and the picture", (b"JFIF" in jd, jd.endswith(b"\x12\x34\xff\xd9")), (True, True))
    expect("ids count up", (it["id"], it2["id"]), ("EV-001", "EV-002"))

    # 2. refusals
    def refused(fn):
        try:
            fn()
        except ea.Refused as exc:
            return str(exc)
        return None
    tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    r = refused(lambda: ea.add(src(d, "c.md", f"token = \"{tok}\"\n".encode()), ["chk-x"], "x", None, 90, "m", None, d, captured_by_kind="human"))
    expect("text holding a credential refused, value not echoed", (r is not None and "line 1" in r and tok not in r), True)
    expect("unknown kind of file refused", refused(lambda: ea.add(src(d, "d.exe", b"MZ"), ["chk-x"], "x", None, 90, "m", None, d, captured_by_kind="human")) is not None, True)
    expect("a .png that is not a PNG refused", refused(lambda: ea.add(src(d, "e.png", b"GIF89a"), ["chk-x"], "x", None, 90, "m", None, d, captured_by_kind="human")) is not None, True)
    big = src(d, "f.txt", b"a" * (ea.MAX_BYTES + 1))
    expect("over 10 MB refused", refused(lambda: ea.add(big, ["chk-x"], "x", None, 90, "m", None, d, captured_by_kind="human")) is not None, True)
    expect("the same file twice refused", refused(lambda: ea.add(src(d, "a2.png", png([(b"tEXt", b"Author\x00someone")])),
                                                                ["chk-x"], "x", None, 90, "m", None, d, captured_by_kind="human")) is not None, True)
    expect("no check named refused", refused(lambda: ea.add(src(d, "g.md", b"ok\n"), [], "x", None, 90, "m", None, d, captured_by_kind="human")) is not None, True)
    expect("nothing said about what it shows refused", refused(lambda: ea.add(src(d, "h.md", b"ok\n"), ["chk-x"], " ", None, 90, "m", None, d, captured_by_kind="human")) is not None, True)
    priv = ea.add(src(d, "i.md", b"private notes\n"), ["chk-x"], "Board minutes", "record", 365, "maintainer",
                  "the maintainer's records, disclosed on request", d, captured_by_kind="human")
    expect("private piece is not copied", ("file" not in priv, priv["held_privately"].startswith("the maintainer")), (True, True))

    # 2b. who added it is said, never assumed
    def cli(*args):
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            try:
                return ea.main(list(args))
            except SystemExit as exc:
                return exc.code
    who = repo()
    base = (src(who, "w.md", b"who added this\n"), "--check", "chk-x", "--shows", "x", "--target", who)
    expect("not saying who added it is refused", cli(*base), 2)
    expect("an unnamed agent is refused", cli(*base, "--added-by", "agent"), 2)
    expect("nothing was written by either", os.path.exists(os.path.join(who, ea.MANIFEST)), False)
    expect("a named agent is accepted", cli(*base, "--added-by", "agent", "--by", "development-agent"), 0)
    expect("the manifest says an agent added it", json.load(open(os.path.join(who, ea.MANIFEST)))["items"][0]["added_by"],
           {"kind": "agent", "role": "development-agent"})
    base2 = (src(who, "w2.md", b"a person added this\n"), "--check", "chk-x", "--shows", "x", "--target", who)
    expect("a person is accepted", cli(*base2, "--added-by", "human"), 0)
    expect("the manifest says a person added it", json.load(open(os.path.join(who, ea.MANIFEST)))["items"][1]["added_by"],
           {"kind": "human", "role": "maintainer"})

    # 3. the validator holds the attestation to the pieces it cites
    commit(d)
    attest(d, "yes", [{"artifact": "EV-001"}, {"artifact": "EV-003"}]); commit(d)
    st, rows = status(d)
    expect("yes citing a matching piece and a private one passes", (st, [r["state"] for r in rows]), ("pass", ["matches", "held-privately"]))
    with open(os.path.join(d, it["file"]), "ab") as fh:
        fh.write(b"x")
    commit(d)
    st, rows = status(d)
    expect("a changed piece makes a yes inconclusive", (st, rows[0]["state"]), ("inconclusive", "changed"))
    attest(d, "no", [{"artifact": "EV-001"}]); commit(d)
    expect("a no stays a no", status(d)[0], "fail")
    os.remove(os.path.join(d, it2["file"])); attest(d, "yes", [{"artifact": "EV-002"}]); commit(d)
    st, rows = status(d)
    expect("a missing piece makes a yes inconclusive", (st, rows[0]["state"]), ("inconclusive", "missing"))
    attest(d, "yes", [{"artifact": "EV-099"}]); commit(d)
    st, rows = status(d)
    expect("an unknown piece makes a yes inconclusive", (st, rows[0]["state"]), ("inconclusive", "unknown"))
    m = json.load(open(os.path.join(d, ea.MANIFEST)))
    m["items"][2]["expires"] = (TODAY - dt.timedelta(days=1)).isoformat()
    json.dump(m, open(os.path.join(d, ea.MANIFEST), "w"))
    attest(d, "yes", [{"artifact": "EV-003"}]); commit(d)
    st, rows = status(d)
    expect("an expired piece makes a yes inconclusive", (st, rows[0]["state"]), ("inconclusive", "expired"))
    attest(d, "yes", [{"description": "a plain citation", "location": "README.md"}]); commit(d)
    st, rows = status(d)
    expect("an attestation citing nothing from the locker is unchanged", (st, rows), ("pass", None))

    # 4. the GitHub collector: what it read, from where, with what, and a hash of it
    import collect_github as cg
    fake = {"repos/o/r": (200, {"visibility": "public", "default_branch": "main",
                                "security_and_analysis": {"secret_scanning": {"status": "enabled"}}, "noise": "x"}),
            "repos/o/r/branches/main/protection": (200, {"required_status_checks": {"strict": True, "contexts": ["validate"]},
                                                         "enforce_admins": {"enabled": True}, "url": "u"}),
            "repos/o/r/rulesets": (200, []), "repos/o/r/vulnerability-alerts": (204, None),
            "repos/o/r/automated-security-fixes": (200, {"enabled": True, "paused": False}),
            "orgs/o": (200, {"two_factor_requirement_enabled": None, "login": "o"})}
    out = cg.collect("o/r", "o", lambda ep: fake[ep])
    expect("collector keeps only the settings it is for", "noise" in json.dumps(out), False)
    expect("collector records each request and its status", [r["endpoint"] for r in out["read"]][:2], ["repos/o/r", "repos/o/r/branches/main/protection"])
    expect("collector reads 204 as on", out["settings"]["dependabot_alerts"], True)
    expect("collector says when a setting could not be read, rather than guessing",
           out["settings"]["org_requires_2fa"], "not visible to this token")
    if problems:
        if not quiet:
            print("gate 31 FAILED:\n  " + "\n  ".join(problems))
        return 1
    return 0


def caught_by(run_):
    global problems
    problems = []
    try:
        run_(quiet=True)
    except Exception:  # a broken guard that crashes the gate is caught too
        return True
    return bool(problems)


def mutations():
    """Break each guard and show the gate notices."""
    caught, total = 0, 0
    global problems, count
    # 1. PNG_KEEP widened to keep tEXt
    total += 1
    old = set(ea.PNG_KEEP); ea.PNG_KEEP.add(b"tEXt")
    caught += caught_by(run)
    ea.PNG_KEEP.clear(); ea.PNG_KEEP.update(old)
    # 2. the validator ignores changed pieces
    total += 1
    orig = V.check_artifacts
    V.check_artifacts = lambda cited, target: ([], [])
    caught += caught_by(run)
    V.check_artifacts = orig
    # 3. text credentials not scanned
    total += 1
    orig_tc = ea.text_credentials
    ea.text_credentials = lambda data, name: []
    caught += caught_by(run)
    ea.text_credentials = orig_tc
    # 4. expiry ignored
    total += 1
    orig_today = V.today
    V.today = lambda: dt.date(2000, 1, 1)
    caught += caught_by(run)
    V.today = orig_today
    # 5. the tool says a person added everything, whoever ran it (its fault up to 0.34.0)
    total += 1
    orig_add = ea.add
    ea.add = lambda *a, **k: orig_add(*a, **{**k, "captured_by_kind": "human"})
    caught += caught_by(run)
    ea.add = orig_add
    return caught, total


if __name__ == "__main__":
    rc = run()
    n = count
    if rc:
        sys.exit(rc)
    caught, total = mutations()
    problems = []
    if caught != total:
        print(f"gate 31 FAILED: only {caught} of {total} mutations caught")
        sys.exit(1)
    print(f"ok: evidence locker, {n} cases; {caught} of {total} mutations caught")
