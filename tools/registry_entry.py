#!/usr/bin/env python3
"""
Build a Registry entry from an artifact.

Sealed (the default for an organization's system, registry 0.3.0):

    python3 tools/registry_entry.py artifact.json --unlisted

writes ./baseline-registry-entry.json: the entry, encrypted with a key derived from a random
registry ID that the tool prints once, to the terminal. Without the ID the entry is an opaque
blob of fixed size: no organization, system, boundary, result, date or digest can be read from
it, and nothing links it to anyone. Keep the ID private; give it to whoever should look the
entry up (an auditor, an insurer, a customer). Send the file, never the ID, to the Foundation.
Do not commit the file anywhere public. To replace an earlier entry, add --replaces with the
old ID; the file then also names (by its opaque name only) the entry to withdraw.

The Foundation publishes a sealed entry with

    python3 tools/registry_entry.py --add baseline-registry-entry.json --registry registry

which checks its format and adds it to registry/unlisted.json (and removes any entry it
replaces), keeping the public count in step. The public site shows only that count and the
opaque blobs; the Registry page derives the entry's name and keys from the ID in the browser,
fetches the whole store, and decrypts locally, so the server never learns which entry was read.

Listed (the Foundation's own record, or a system whose owner wants everything public):

    python3 tools/registry_entry.py artifact.json \\
        --id blr-acme-api --artifact-url https://acme.example/baseline/artifact.json

The entry is a pointer to evidence, never a substitute for it: it carries the digest of the
artifact it describes. It expires on drift as well as on time, which is why stale_after
defaults to 90 days rather than a year.

The seal (format baseline-registry-sealed-v1) uses HMAC-SHA256 only, so the toolkit needs
nothing beyond the Python standard library and the browser needs only Web Crypto:
  K(label)  = HMAC-SHA256(key = UTF-8 bytes of the ID, msg = "baseline-registry-v1/" + label)
  name      = hex(K("name"));  ke = K("enc");  km = K("mac")
  keystream = HMAC-SHA256(ke, nonce || uint32-be(i)) for i = 0, 1, ... (a PRF in counter mode)
  ct        = (plaintext JSON, padded with spaces to 2048 bytes) XOR keystream
  tag       = HMAC-SHA256(km, "baseline-registry-v1/tag" || nonce || ct)   (encrypt-then-MAC)
Each ID is used for one entry only, and every seal also has a fresh random 16-byte nonce.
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


def seal(rid: str, entry: dict) -> dict:
    pt = json.dumps(entry, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(pt) > PAD:
        raise ValueError(f"the entry is {len(pt)} bytes; at most {PAD} can be sealed")
    pt += b" " * (PAD - len(pt))
    nonce = secrets.token_bytes(16)
    ct = bytes(a ^ b for a, b in zip(pt, _keystream(_k(rid, "enc"), nonce, PAD)))
    tag = hmac.new(_k(rid, "mac"), b"baseline-registry-v1/tag" + nonce + ct, hashlib.sha256).hexdigest()
    return {"nonce": nonce.hex(), "ct": base64.b64encode(ct).decode(), "tag": tag}


def unseal(rid: str, blob: dict) -> dict:
    """The entry, if the blob was sealed with this ID and has not been altered; ValueError otherwise."""
    nonce, ct = bytes.fromhex(blob["nonce"]), base64.b64decode(blob["ct"], validate=True)
    want = hmac.new(_k(rid, "mac"), b"baseline-registry-v1/tag" + nonce + ct, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, str(blob["tag"])):
        raise ValueError("the entry does not open with this ID, or it has been altered")
    pt = bytes(a ^ b for a, b in zip(ct, _keystream(_k(rid, "enc"), nonce, len(ct))))
    return json.loads(pt.decode("utf-8").rstrip(" "))


def blob_problem(blob) -> str | None:
    """None if blob has exactly the sealed format's shape and size."""
    if not isinstance(blob, dict) or set(blob) != {"nonce", "ct", "tag"}:
        return "a sealed entry has exactly nonce, ct and tag"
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
        return {"format": FORMAT, "entries": {}}
    with open(path, encoding="utf-8") as fh:
        store = json.load(fh)
    if store.get("format") != FORMAT or not isinstance(store.get("entries"), dict):
        raise ValueError(f"{path} is not a {FORMAT} store")
    for name, blob in store["entries"].items():
        if not re.fullmatch(r"[0-9a-f]{64}", name) or blob_problem(blob):
            raise ValueError(f"{path}: entry {name[:16]}… is malformed: {blob_problem(blob) or 'bad name'}")
    return store


STORE_COMMENT = ("Sealed Registry entries (format baseline-registry-sealed-v1; see tools/registry_entry.py). Each "
                 "opens only with the registry ID its organization holds; without it an entry is an opaque, "
                 "fixed-size blob. The Registry page fetches this whole file and opens the one entry locally.")


def save(registry: str, store: dict):
    """Write the store and the index's count, each atomically."""
    store = {"$comment": STORE_COMMENT, "format": FORMAT,
             "entries": dict(sorted(store["entries"].items()))}
    write_atomic(os.path.join(registry, STORE), json.dumps(store, indent=1) + "\n")
    ipath = os.path.join(registry, "index.json")
    with open(ipath, encoding="utf-8") as fh:
        idx = json.load(fh)
    idx["systems_registered"] = len(idx.get("entries", [])) + len(store["entries"])
    write_atomic(ipath, json.dumps(idx, indent=2, ensure_ascii=False) + "\n")


def show_id(rid: str):
    """Print the ID where it is least likely to be kept: the terminal, not a log."""
    msg = (f"\nRegistry ID: {rid}\nKeep it private. Give it only to whoever should look the entry up. "
           f"It is not stored anywhere, and it cannot be recovered.\n\n")
    try:
        with open("/dev/tty", "w") as tty:
            tty.write(msg)
        return
    except OSError:
        sys.stderr.write(msg)


# ---------------------------------------------------------------- commands

def make_unlisted(args, a, raw, counts) -> int:
    if os.environ.get("CI") and not args.allow_ci:
        print("error: refusing to make a sealed entry in CI, where the ID would land in a log. Run it on your own "
              "machine (or pass --allow-ci if this run's output is private).", file=sys.stderr)
        return 2
    if a["baseline"]["tier"] != "attested":
        print("error: only Attested entries can be sealed today; a Certified entry carries its assessor", file=sys.stderr)
        return 2
    replaces = (args.replaces or "").strip()
    if replaces and not UNLISTED_ID.match(replaces):
        print("error: --replaces takes the earlier entry's registry ID (blr-u- and 32 hexadecimal characters)",
              file=sys.stderr)
        return 2
    rid = "blr-u-" + secrets.token_hex(16)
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
    out = {"format": FORMAT, "name": entry_name(rid), "sealed": seal(rid, entry)}
    if replaces:
        out["withdraws"] = entry_name(replaces)
    path = args.out or "baseline-registry-entry.json"
    if os.path.exists(path):
        print(f"error: {path} exists; move it or pass --out", file=sys.stderr)
        return 2
    write_atomic(path, json.dumps(out, indent=1) + "\n")
    show_id(rid)
    print(f"wrote {path}. Send this file, never the ID, to hello@thebaselinefoundation.org. Do not commit it to a "
          f"public repository or fork.", file=sys.stderr)
    return 0


def add(args) -> int:
    """The Foundation's side: publish a sealed entry file."""
    with open(args.add, encoding="utf-8") as fh:
        sub = json.load(fh)
    if not isinstance(sub, dict) or sub.get("format") != FORMAT or set(sub) - {"format", "name", "sealed", "withdraws"}:
        print("error: not a sealed entry file", file=sys.stderr)
        return 1
    name, blob = sub.get("name"), sub.get("sealed")
    if not isinstance(name, str) or not re.fullmatch(r"[0-9a-f]{64}", name) or blob_problem(blob):
        print(f"error: malformed sealed entry: {blob_problem(blob) or 'bad name'}", file=sys.stderr)
        return 1
    w = sub.get("withdraws")
    if w is not None and (not isinstance(w, str) or not re.fullmatch(r"[0-9a-f]{64}", w)):
        print("error: withdraws is not an entry name", file=sys.stderr)
        return 1
    store = load_store(args.registry)
    if name in store["entries"]:
        print("error: an entry with that name is already published", file=sys.stderr)
        return 1
    if w is not None and w not in store["entries"]:
        print("note: the entry it replaces is not published; adding it anyway", file=sys.stderr)
    if args.check:
        print("ok: a well-formed sealed entry", file=sys.stderr)
        return 0
    store["entries"].pop(w, None)
    store["entries"][name] = blob
    save(args.registry, store)
    print(f"published; {len(store['entries'])} sealed entr{'y' if len(store['entries']) == 1 else 'ies'}",
          file=sys.stderr)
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
    ap.add_argument("--replaces", default="", help="with --unlisted: the registry ID of the entry this one replaces")
    ap.add_argument("--allow-ci", action="store_true")
    ap.add_argument("--add", default="", help="the Foundation: publish a sealed entry file")
    ap.add_argument("--check", action="store_true", help="with --add: only check the file")
    ap.add_argument("--registry", default="registry")
    args = ap.parse_args()

    if args.add:
        return add(args)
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
