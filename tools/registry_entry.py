#!/usr/bin/env python3
"""
Build a Registry entry from an artifact.

Sealed (the default for an organization's system, registry 0.3.0):

    python3 tools/registry_entry.py artifact.json --unlisted

writes ./baseline-registry-entry.json and shows two secrets once, on the terminal:

  - the owner key (blr-k-...), which the organization keeps. Only it can replace or withdraw
    the entry.
  - the registry ID (blr-u-...), derived from the owner key, which the organization gives to
    whoever should look the entry up (an auditor, an insurer, a customer). It opens the entry
    but, once the entry is published, cannot change or withdraw it. Share it only after that:
    the seal is symmetric, so until then anyone holding the ID could send in an entry under it
    first (--add refuses the second one and says so).

Without the ID the entry is an opaque, fixed-size blob: no result, date or digest can be read
from it. Send the file, and nothing else, to the Foundation, and do not commit it anywhere
public. The Foundation sees who sent it; nothing published says. To replace an entry, add
--replaces; to withdraw one, use --withdraw. Either asks for the old owner key on the terminal
(or reads it from standard input), never from the command line.

The Foundation publishes a submission with

    python3 tools/registry_entry.py --add baseline-registry-entry.json --registry registry

which checks its format, refuses a withdrawal whose token does not match the entry's published
withdraw check, and updates registry/unlisted.json and the public count. The Foundation cannot
read entries, so the count is of the sealed submissions it has received: it vouches for
nothing more. The Registry page derives the entry's name and keys from the ID in the browser,
fetches the whole store, opens the entry locally and checks it against the entry schema, so
the server never learns which entry was read.

Listed (the Foundation's own record, or a system whose owner wants everything public):

    python3 tools/registry_entry.py artifact.json \\
        --id blr-acme-api --artifact-url https://acme.example/baseline/artifact.json

The entry is a pointer to evidence, never a substitute for it: it carries the digest of the
artifact it describes. It expires on drift as well as on time, which is why stale_after
defaults to 90 days rather than a year.

The seal (format baseline-registry-sealed-v1) uses HMAC-SHA256 only, so the toolkit needs
nothing beyond the Python standard library and the browser needs only Web Crypto:
  K(secret, label) = HMAC-SHA256(key = UTF-8 bytes of secret, msg = "baseline-registry-v1/" + label)
  ID        = "blr-u-" + first 32 hex characters of K(owner key, "read")
  name      = hex(K(ID, "name"));  ke = K(ID, "enc");  km = K(ID, "mac")
  keystream = HMAC-SHA256(ke, nonce || uint32-be(i)) for i = 0, 1, ... (a PRF in counter mode)
  ct        = (plaintext JSON, padded with spaces to 2048 bytes) XOR keystream
  tag       = HMAC-SHA256(km, "baseline-registry-v1/tag" || nonce || ct || wv)   (encrypt-then-MAC)
  withdraw token = hex(K(owner key, "withdraw"));  wv = SHA-256 of the token, published with the entry
The store keeps withdrawn entries' names ("withdrawn"), so a name is never used again.
Each owner key is used for one entry only, and every seal also has a fresh random 16-byte nonce.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import tempfile

UNLISTED_ID = re.compile(r"^blr-u-[0-9a-f]{32}$")
OWNER_KEY = re.compile(r"^blr-k-[0-9a-f]{32}$")
CI_VARS = ("CI", "GITHUB_ACTIONS", "GITLAB_CI", "TF_BUILD", "JENKINS_URL", "BUILD_ID", "BUILDKITE", "CIRCLECI",
           "TRAVIS", "TEAMCITY_VERSION", "BITBUCKET_BUILD_NUMBER", "CODEBUILD_BUILD_ID", "DRONE")
FORMAT = "baseline-registry-sealed-v1"
PAD = 2048
STORE = "unlisted.json"
SUMMARY_KEYS = ("controls", "satisfied", "exceptions", "deviations_accepted", "not_applicable",
                "awaiting_attestation", "not_tested", "no_check_defined")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VERSION = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}$")


# ---------------------------------------------------------------- the seal

def _k(rid: str, label: str) -> bytes:
    return hmac.new(rid.encode("utf-8"), ("baseline-registry-v1/" + label).encode(), hashlib.sha256).digest()


def registry_id(owner_key: str) -> str:
    """The ID an organization shares, derived from the owner key it keeps. The ID opens the entry; only the
    owner key can withdraw or replace it, so a reader given the ID cannot change a published entry."""
    return "blr-u-" + _k(owner_key, "read").hex()[:32]


def withdraw_token(owner_key: str) -> str:
    return _k(owner_key, "withdraw").hex()


def withdraw_check(owner_key: str) -> str:
    """Published beside the entry: the SHA-256 of its withdraw token, which only the owner key gives."""
    return hashlib.sha256(withdraw_token(owner_key).encode()).hexdigest()


def entry_name(rid: str) -> str:
    """The opaque name an entry is published under, derived from its ID."""
    return _k(rid, "name").hex()


def _keystream(ke: bytes, nonce: bytes, n: int) -> bytes:
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hmac.new(ke, nonce + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])


def _tag(rid: str, nonce: bytes, ct: bytes, wv: str) -> str:
    """The MAC covers the withdraw check too, so nobody without the ID (in transit, or at the Foundation)
    can swap in a withdraw check of their own."""
    return hmac.new(_k(rid, "mac"), b"baseline-registry-v1/tag" + nonce + ct + str(wv).encode("ascii"),
                    hashlib.sha256).hexdigest()


def seal(rid: str, entry: dict, wv: str) -> dict:
    pt = json.dumps(entry, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(pt) > PAD:
        raise ValueError(f"the entry is {len(pt)} bytes; at most {PAD} can be sealed")
    pt += b" " * (PAD - len(pt))
    nonce = secrets.token_bytes(16)
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(_k(rid, "enc"), nonce, PAD)))
    tag = _tag(rid, nonce, ct, wv)
    return {"nonce": nonce.hex(), "ct": base64.b64encode(ct).decode(), "tag": tag}


def unseal(rid: str, blob: dict, wv: str | None = None) -> dict:
    """The entry, if the blob was sealed with this ID and this withdraw check (the stored blob's own, unless
    given) and has not been altered; ValueError otherwise."""
    nonce, ct = bytes.fromhex(blob["nonce"]), base64.b64decode(blob["ct"], validate=True)
    want = _tag(rid, nonce, ct, wv if wv is not None else blob.get("wv", ""))
    if not hmac.compare_digest(want, str(blob["tag"])):
        raise ValueError("the entry does not open with this ID, or it has been altered")
    pt = bytes(a ^ b for a, b in zip(ct, _keystream(_k(rid, "enc"), nonce, len(ct))))
    return json.loads(pt.decode("utf-8").rstrip(" "))


def blob_problem(blob, stored: bool = False) -> str | None:
    """None if blob has exactly the sealed format's shape and size (and, as stored, its withdraw check)."""
    keys = {"nonce", "ct", "tag", "wv"} if stored else {"nonce", "ct", "tag"}
    if not isinstance(blob, dict) or set(blob) != keys:
        return "a sealed entry has exactly " + ", ".join(sorted(keys))
    if stored and not re.fullmatch(r"[0-9a-f]{64}", str(blob["wv"])):
        return "wv is not a SHA-256"
    if not re.fullmatch(r"[0-9a-f]{32}", str(blob["nonce"])) or not re.fullmatch(r"[0-9a-f]{64}", str(blob["tag"])):
        return "nonce or tag is not hexadecimal of the right length"
    try:
        ct = base64.b64decode(blob["ct"], validate=True)
    except Exception:
        return "ct is not base64"
    if len(ct) != PAD:
        return f"ct is {len(ct)} bytes, not {PAD}"
    return None


# ---------------------------------------------------------------- the entry inside the seal

def summary_of(a, counts):
    return {
        "controls": len(a["controls"]),
        "satisfied": counts.get("satisfied", 0),
        "exceptions": counts.get("exception", 0) + counts.get("partial", 0),
        "deviations_accepted": counts.get("deviation-accepted", 0),
        "not_applicable": counts.get("not-applicable", 0),
        "awaiting_attestation": counts.get("awaiting-attestation", 0),
        "not_tested": counts.get("undetermined", 0),
        "no_check_defined": counts.get("no-check-defined", 0),
    }


def entry_problems(e) -> list:
    """What is wrong with a plaintext entry against registry/unlisted.schema.json."""
    out = []
    want = {"tier", "run_on", "registered_on", "artifact_sha256", "protocol_version", "crosswalk_version",
            "crosswalk_status", "executor_type", "summary", "stale_after"}
    if not isinstance(e, dict) or set(e) != want:
        return [f"an entry has exactly {sorted(want)}"]
    if e["tier"] != "attested":
        out.append("tier must be attested")
    for k in ("run_on", "registered_on", "stale_after"):
        if not isinstance(e[k], str) or not DATE.match(e[k]):
            out.append(f"{k} is not a date")
    if not out and not e["run_on"] <= e["registered_on"] <= e["stale_after"]:
        out.append("the dates are out of order")
    if not re.fullmatch(r"[0-9a-f]{64}", str(e["artifact_sha256"])):
        out.append("artifact_sha256 is not a SHA-256")
    for k in ("protocol_version", "crosswalk_version"):
        if not isinstance(e[k], str) or not VERSION.match(e[k]):
            out.append(f"{k} is not a version")
    if e["crosswalk_status"] not in ("seed", "reviewed"):
        out.append("crosswalk_status is not seed or reviewed")
    if e["executor_type"] not in ("self-hosted", "independent"):
        out.append("executor_type is not self-hosted or independent")
    s = e["summary"]
    if not isinstance(s, dict) or set(s) != set(SUMMARY_KEYS) or any(
            isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in s.values()):
        out.append("summary does not have exactly the eight counts")
    elif sum(v for k, v in s.items() if k != "controls") != s["controls"]:
        out.append("summary does not add up to its control count")
    return out


# ---------------------------------------------------------------- files

def write_atomic(path: str, text: str):
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".registry-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def load_store(registry: str) -> dict:
    path = os.path.join(registry, STORE)
    if not os.path.exists(path):
        return {"format": FORMAT, "entries": {}, "withdrawn": {}}
    with open(path, encoding="utf-8") as fh:
        store = json.load(fh)
    if not isinstance(store, dict) or store.get("format") != FORMAT or not isinstance(store.get("entries"), dict) \
            or not isinstance(store.setdefault("withdrawn", {}), dict):
        raise ValueError(f"{path} is not a {FORMAT} store")
    if set(store["entries"]) & set(store["withdrawn"]):
        raise ValueError(f"{path}: a name is both published and withdrawn")
    for name, wv in store["withdrawn"].items():
        if not re.fullmatch(r"[0-9a-f]{64}", name) or not re.fullmatch(r"[0-9a-f]{64}", str(wv)):
            raise ValueError(f"{path}: withdrawn name {name[:16]}… is malformed")
    for name, blob in store["entries"].items():
        if not re.fullmatch(r"[0-9a-f]{64}", name) or blob_problem(blob, stored=True):
            raise ValueError(f"{path}: entry {name[:16]}… is malformed: {blob_problem(blob, stored=True) or 'bad name'}")
    return store


STORE_COMMENT = ("Sealed Registry entries (format baseline-registry-sealed-v1; see tools/registry_entry.py). Each "
                 "opens only with the registry ID its organization holds; without it an entry is an opaque, "
                 "fixed-size blob. The Registry page fetches this whole file and opens the one entry locally. "
                 "'withdrawn' keeps the names of withdrawn entries, with their withdraw checks, so a name is never "
                 "used again.")


CONSUMED = "0" * 64   # a withdrawn entry already replaced: no SHA-256 equals it, so no token matches again


def save(registry: str, store: dict):
    """Write the store, then the index's count and date, each atomically. If the second write fails, the
    count is out of step until the next --add; the self-test (gate 21) fails on a committed mismatch."""
    store = {"$comment": STORE_COMMENT, "format": FORMAT,
             "entries": dict(sorted(store["entries"].items())),
             "withdrawn": dict(sorted(store.get("withdrawn", {}).items()))}
    write_atomic(os.path.join(registry, STORE), json.dumps(store, indent=1) + "\n")
    ipath = os.path.join(registry, "index.json")
    with open(ipath, encoding="utf-8") as fh:
        idx = json.load(fh)
    idx["systems_registered"] = len(idx.get("entries", [])) + len(store["entries"])
    idx["updated"] = dt.datetime.now(dt.timezone.utc).date().isoformat()
    write_atomic(ipath, json.dumps(idx, indent=2, ensure_ascii=False) + "\n")


def in_ci() -> bool:
    return any(os.environ.get(v) for v in CI_VARS)


def tty_writer():
    """Somewhere to show the secrets that is not a log: the terminal. None if there is none."""
    try:
        return open("/dev/tty", "w")
    except OSError:
        return None


def show_secrets(out, owner_key: str, rid: str):
    out.write(f"\nOwner key:   {owner_key}\n  Keep it secret. It is needed only to replace or withdraw this entry, "
              f"and it opens it too.\nRegistry ID: {rid}\n  Give it only to whoever should look the entry up. "
              f"It opens the entry. Share it only once the entry is published and you have opened it on the "
              f"Registry page.\nNeither is stored anywhere, and neither can "
              f"be recovered.\n\n")
    out.flush()


def read_owner_key(prompt: str) -> str:
    """Read an owner key from the terminal without echo, or from standard input; never from the command line."""
    if sys.stdin.isatty():
        import getpass
        key = getpass.getpass(prompt)
    else:
        key = sys.stdin.readline()
    return key.strip().lower()


def refuse_where_logged(args) -> bool:
    if in_ci() and not args.allow_ci:
        print("error: refusing to run in CI, where the keys would land in a log. Run it on your own machine (or "
              "pass --allow-ci if this run's output is private).", file=sys.stderr)
        return True
    return False


def write_submission(args, out: dict) -> int:
    path = args.out or "baseline-registry-entry.json"
    if os.path.exists(path):
        print(f"error: {path} exists; move it or pass --out", file=sys.stderr)
        return 2
    write_atomic(path, json.dumps(out, indent=1) + "\n")
    print(f"wrote {path}. Send this file, and nothing else, to hello@thebaselinefoundation.org. Do not commit it "
          f"to a public repository or fork.", file=sys.stderr)
    return 0


def old_entry(args):
    """The withdraw fields for the entry being replaced or withdrawn, from its owner key; None on error."""
    old = read_owner_key("Owner key of the entry to withdraw: ")
    if not OWNER_KEY.match(old):
        print("error: an owner key is blr-k- and 32 hexadecimal characters (the registry ID cannot withdraw an "
              "entry)", file=sys.stderr)
        return None
    return {"withdraws": entry_name(registry_id(old)), "withdraw_token": withdraw_token(old)}


# ---------------------------------------------------------------- commands

def make_unlisted(args, a, raw, counts) -> int:
    if refuse_where_logged(args):
        return 2
    if a["baseline"]["tier"] != "attested":
        print("error: only Attested entries can be sealed today; a Certified entry carries its assessor", file=sys.stderr)
        return 2
    tty = tty_writer()
    if tty is None and not args.allow_ci:
        print("error: there is no terminal to show the keys on. Run it in a terminal (or pass --allow-ci to show "
              "them on standard error, if this run's output is private).", file=sys.stderr)
        return 2
    finished = dt.date.fromisoformat(a["run"]["finished"][:10])
    today = dt.datetime.now(dt.timezone.utc).date()
    entry = {
        "tier": a["baseline"]["tier"],
        "run_on": str(finished),
        "registered_on": str(max(today, finished)),
        "artifact_sha256": hashlib.sha256(raw).hexdigest(),
        "protocol_version": a["baseline"]["protocol_version"],
        "crosswalk_version": a["baseline"]["crosswalk_version"],
        "crosswalk_status": a["baseline"].get("crosswalk_status", "seed"),
        "executor_type": (a["run"].get("executor") or {}).get("type", "self-hosted"),
        "summary": summary_of(a, counts),
        "stale_after": str(finished + dt.timedelta(days=90)),
    }
    bad = entry_problems(entry)
    if bad:
        print("error: the record cannot be registered: " + "; ".join(bad), file=sys.stderr)
        return 1
    if entry["stale_after"] < entry["registered_on"]:
        print("error: the record is more than 90 days old; run the validator again first", file=sys.stderr)
        return 1
    extra = {}
    if args.replaces:
        extra = old_entry(args)
        if extra is None:
            return 2
    owner_key = "blr-k-" + secrets.token_hex(16)
    rid = registry_id(owner_key)
    wv = withdraw_check(owner_key)
    out = {"format": FORMAT, "name": entry_name(rid), "sealed": seal(rid, entry, wv), "wv": wv,
           **extra}
    rc = write_submission(args, out)
    if rc == 0:
        show_secrets(tty or sys.stderr, owner_key, rid)
    if tty:
        tty.close()
    return rc


def make_withdrawal(args) -> int:
    if refuse_where_logged(args):
        return 2
    extra = old_entry(args)
    if extra is None:
        return 2
    return write_submission(args, {"format": FORMAT, **extra})


def add(args) -> int:
    """The Foundation's side: publish a sealed entry file, or a withdrawal."""
    with open(args.add, encoding="utf-8") as fh:
        sub = json.load(fh)
    allowed = {"format", "name", "sealed", "wv", "withdraws", "withdraw_token"}
    if not isinstance(sub, dict) or sub.get("format") != FORMAT or set(sub) - allowed:
        print("error: not a sealed entry file", file=sys.stderr)
        return 1
    adds = "name" in sub or "sealed" in sub or "wv" in sub
    withdraws = "withdraws" in sub or "withdraw_token" in sub
    if not adds and not withdraws:
        print("error: the file neither adds nor withdraws an entry", file=sys.stderr)
        return 1
    hexes = lambda v: isinstance(v, str) and re.fullmatch(r"[0-9a-f]{64}", v)
    store = load_store(args.registry)
    if adds:
        name, blob, wv = sub.get("name"), sub.get("sealed"), sub.get("wv")
        if not hexes(name) or not hexes(wv) or blob_problem(blob):
            print(f"error: malformed sealed entry: {blob_problem(blob) or 'bad name or withdraw check'}",
                  file=sys.stderr)
            return 1
        if name in store["entries"] or name in store["withdrawn"]:
            print("error: an entry has already been published under that name. Only someone holding its registry "
                  "ID can make an entry under it, so the ID has been given out or leaked before this entry was "
                  "published. Do not publish it. Ask the sender to make a new entry, and to share the new ID only "
                  "once the entry is published and they have opened it on the Registry page. Anyone holding the "
                  "old ID now sees the other entry, so retire it: --retire " + name + " --registry "
                  + args.registry, file=sys.stderr)
            return 1
    if withdraws:
        w, token = sub.get("withdraws"), sub.get("withdraw_token")
        if not hexes(w) or not hexes(token):
            print("error: a withdrawal names the entry and carries its withdraw token", file=sys.stderr)
            return 1
        if w in store["entries"]:
            want = store["entries"][w]["wv"]
        elif w in store["withdrawn"] and adds:
            want = store["withdrawn"][w]   # a replacement whose old entry was already withdrawn
        else:
            print("error: the entry to withdraw is not published (if it is in this same batch, add it first)",
                  file=sys.stderr)
            return 1
        if not hmac.compare_digest(hashlib.sha256(token.encode()).hexdigest(), want):
            print("error: the withdraw token does not match that entry; only its owner key can withdraw it",
                  file=sys.stderr)
            return 1
    if args.check:
        print("ok: a well-formed " + ("replacement" if adds and withdraws else "entry" if adds else "withdrawal"),
              file=sys.stderr)
        return 0
    if withdraws:
        w = sub["withdraws"]
        old = store["entries"].pop(w)["wv"] if w in store["entries"] else store["withdrawn"][w]
        # a bare withdrawal leaves the token usable once more, for the replacement it was taken from;
        # a replacement uses it up, so one old entry is replaced at most once
        store["withdrawn"][w] = CONSUMED if adds else old
    if adds:
        store["entries"][sub["name"]] = {**sub["sealed"], "wv": sub["wv"]}
    save(args.registry, store)
    n = len(store["entries"])
    print(f"published; {n} sealed entr{'y' if n == 1 else 'ies'}", file=sys.stderr)
    return 0


def retire(args) -> int:
    """The Foundation's side: withdraw a published entry without its token, when its name was taken by
    someone else before the real entry arrived (the real sender reports it). Readers of that ID would
    otherwise keep seeing the other entry."""
    store = load_store(args.registry)
    name = args.retire.strip().lower()
    if name not in store["entries"]:
        print("error: no published entry has that name", file=sys.stderr)
        return 1
    store["withdrawn"][name] = CONSUMED
    del store["entries"][name]
    save(args.registry, store)
    print("retired; the name is never used again", file=sys.stderr)
    return 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("artifact", nargs="?")
    ap.add_argument("--id", default="", help="a listed entry's id: blr-<name>")
    ap.add_argument("--artifact-url", default="")
    ap.add_argument("--report-url", default="")
    ap.add_argument("--oscal-url", default="")
    ap.add_argument("--organization", default="")
    ap.add_argument("--valid-days", type=int, default=90)
    ap.add_argument("--out", default="")
    ap.add_argument("--unlisted", action="store_true", help="make a sealed entry (the default for an organization)")
    ap.add_argument("--replaces", action="store_true",
                    help="with --unlisted: replace an earlier entry (its owner key is asked for, never taken as an argument)")
    ap.add_argument("--withdraw", action="store_true", help="withdraw an entry (its owner key is asked for)")
    ap.add_argument("--allow-ci", action="store_true")
    ap.add_argument("--add", default="", help="the Foundation: publish a sealed entry file")
    ap.add_argument("--check", action="store_true", help="with --add: only check the file")
    ap.add_argument("--registry", default="registry")
    ap.add_argument("--retire", default="", help="the Foundation: withdraw an entry whose name was taken early")
    args = ap.parse_args()

    try:
        if args.add:
            return add(args)
        if args.retire:
            return retire(args)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.withdraw:
        return make_withdrawal(args)
    if not args.artifact:
        ap.error("an artifact is needed")
    with open(args.artifact, "rb") as fh:
        raw = fh.read()
    a = json.loads(raw)
    counts = {}
    for c in a["controls"]:
        counts[c["status_detail"]] = counts.get(c["status_detail"], 0) + 1
    if args.unlisted:
        if args.id:
            print("error: a sealed entry's ID is made by the tool; do not pass --id", file=sys.stderr)
            return 2
        return make_unlisted(args, a, raw, counts)
    if not args.id or not args.artifact_url:
        print("error: a listed entry needs --id and --artifact-url (or use --unlisted)", file=sys.stderr)
        return 2

    entry = {
        "id": args.id,
        "subject": a["subject"]["name"],
        "boundary": a["subject"].get("boundary", ""),
        "tier": a["baseline"]["tier"],
        "run_finished": a["run"]["finished"],
        "artifact": args.artifact_url,
        "artifact_sha256": hashlib.sha256(raw).hexdigest(),
        "protocol_version": a["baseline"]["protocol_version"],
        "crosswalk_version": a["baseline"]["crosswalk_version"],
        "crosswalk_status": a["baseline"].get("crosswalk_status", "seed"),
        "executor": a["run"]["executor"],
        # One line per outcome the Protocol distinguishes, and no bucket that merges two of them,
        # so the numbers add up to the control count. A registry that cannot be arithmetically
        # checked is decoration.
        "summary": {**summary_of(a, counts), "frameworks": sorted(a["standards"])},
        "stale_after": str(dt.date.fromisoformat(a["run"]["finished"][:10])
                           + dt.timedelta(days=args.valid_days)),
    }
    if args.organization:
        entry["organization"] = args.organization
    if args.report_url:
        entry["report"] = args.report_url
    if args.oscal_url:
        entry["oscal"] = args.oscal_url
    if entry["tier"] == "certified":
        entry["assessor"] = {"name": "", "organization": "", "credential": "", "signed_on": ""}
        print("note: certified entries require an assessor block — fill it before publishing", file=sys.stderr)

    s = entry["summary"]
    tally = sum(s[k] for k in SUMMARY_KEYS if k != "controls")
    if tally != s["controls"]:
        print(f"error: the summary accounts for {tally} controls but the artifact has "
              f"{s['controls']}. A registry entry whose numbers do not add up is worse "
              f"than none; fix the mapping rather than publishing it.", file=sys.stderr)
        return 1

    out = args.out or "registry-entry.json"
    write_atomic(out, json.dumps(entry, indent=2) + "\n")
    print(f"{entry['id']}: {entry['summary']['satisfied']} satisfied, "
          f"{entry['summary']['exceptions']} exception(s), stale after {entry['stale_after']} → {out}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
