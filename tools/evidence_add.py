#!/usr/bin/env python3
"""Add a piece of evidence (a screenshot, an export, a document, a record) to the evidence locker.

    python3 tools/evidence_add.py FILE --check CHECK_ID --shows "what it shows" --added-by human|agent [--kind KIND]
        [--expires-days N] [--by ROLE] (required for an agent: its name) [--private "where it is kept"] [--target DIR]

The locker is evidence/artifacts/ in the system's repository, with one manifest,
evidence/artifacts/manifest.json, that lists every piece: what it is, what it shows, which checks it
supports, who added it and when, when it stops counting, and the SHA-256 of its bytes. An attestation
cites a piece by its id ({"artifact": "EV-001"} in its evidence list), and the validator then holds
the attestation to that exact file: a piece that has changed, gone missing or expired turns a "yes"
into inconclusive (Protocol §3.12).

What this tool does with the file, before anything is written:
- refuses a file over 10 MB, a symbolic link, and a kind it does not know;
- removes hidden metadata from PNG and JPEG images (text chunks, EXIF, XMP, comments: these can hold
  where and on what device a picture was taken); other images are refused, so nothing passes unread;
- leaves a PDF as it is, and says so: a PDF can carry its author and the software that made it, so check it
  before adding it;
- refuses a text file (Markdown, text, CSV, JSON, YAML, HTML) that looks like it holds a credential,
  naming the line and the kind, never the value;
- with --private, copies nothing: it records the hash and where the file is kept, for evidence that
  should not sit in the repository (a public one above all). The validator then reports it as held
  privately, with its hash, for an assessor to ask to see.

Whoever runs it says which they are, a person or an AI agent (--added-by): it is never assumed, so the
manifest does not say a person did what an agent did.

It never decides whether the evidence is good enough. A person reads it and answers the check; an AI may
describe what a picture seems to show, but may not decide. Python 3.9 or newer, standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "checks"))

MAX_BYTES = 10 * 1024 * 1024
KINDS = ("screenshot", "export", "document", "record")
ADDED_BY = ("human", "agent", "tool")
# How strong each kind is, strongest first, so a report can say what an answer rests on.
STRENGTH = {"export": "an export read from the system by a tool", "record": "a dated record kept as work is done",
            "document": "a document", "screenshot": "a screenshot, with a person's word for what it shows"}
TEXT_SUFFIXES = (".md", ".txt", ".csv", ".json", ".yaml", ".yml", ".html", ".htm", ".xml", ".log")
IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg")
OTHER_SUFFIXES = (".pdf",)
MANIFEST = os.path.join("evidence", "artifacts", "manifest.json")
# PNG chunks kept: what is needed to draw the picture. Everything else (tEXt, zTXt, iTXt, eXIf, tIME, ...)
# goes, because that is where software writes who, where and on what.
PNG_KEEP = {b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT", b"pHYs"}
PNG_SIG = b"\x89PNG\r\n\x1a\n"


class Refused(Exception):
    pass


def strip_png(data: bytes) -> tuple[bytes, list[str]]:
    if not data.startswith(PNG_SIG):
        raise Refused("the file is named .png but is not a PNG image")
    out, gone, i = [PNG_SIG], [], len(PNG_SIG)
    while i < len(data):
        if i + 8 > len(data):
            raise Refused("the PNG image is cut short")
        length, ctype = struct.unpack(">I4s", data[i:i + 8])
        end = i + 12 + length
        if end > len(data):
            raise Refused("the PNG image is cut short")
        if ctype in PNG_KEEP:
            out.append(data[i:end])
        else:
            gone.append(ctype.decode("latin-1"))
        i = end
        if ctype == b"IEND":
            break
    return b"".join(out), gone


def strip_jpeg(data: bytes) -> tuple[bytes, list[str]]:
    if not data.startswith(b"\xff\xd8"):
        raise Refused("the file is named .jpg but is not a JPEG image")
    out, gone, i = [b"\xff\xd8"], [], 2
    while i < len(data):
        if data[i] != 0xFF:
            raise Refused("the JPEG image could not be read")
        marker = data[i + 1]
        if marker == 0xDA:  # start of scan: the picture itself follows, to the end
            out.append(data[i:])
            break
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            out.append(data[i:i + 2])
            i += 2
            continue
        if i + 4 > len(data):
            raise Refused("the JPEG image is cut short")
        length = struct.unpack(">H", data[i + 2:i + 4])[0]
        seg = data[i:i + 2 + length]
        # APP0 (JFIF) and APP14 (Adobe colour) are kept: the picture needs them. APP1 (EXIF, XMP),
        # the other APPn and comments (COM) go.
        if (0xE1 <= marker <= 0xEF and marker != 0xEE) or marker == 0xFE:
            gone.append("APP%d" % (marker - 0xE0) if marker != 0xFE else "COM")
        else:
            out.append(seg)
        i += 2 + length
    return b"".join(out), gone


def text_credentials(data: bytes, name: str) -> list[str]:
    import _secret_scan  # the toolkit's own scan, beside the checks
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("the text file is not UTF-8, so it cannot be read for credentials")
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        for _, _, what in _secret_scan.find(line, "general", name):
            found.append(f"line {n}: {what}")
    return found


def load_manifest(target: str) -> dict:
    path = os.path.join(target, MANIFEST)
    if not os.path.exists(path):
        return {"manifest": "baseline-evidence-locker", "version": 1, "items": []}
    with open(path, encoding="utf-8") as fh:
        m = json.load(fh)
    if not isinstance(m, dict) or not isinstance(m.get("items"), list):
        raise Refused(f"{MANIFEST} is not a locker manifest")
    return m


def next_id(m: dict) -> str:
    nums = [int(x["id"][3:]) for x in m["items"] if re.fullmatch(r"EV-\d+", str(x.get("id", "")))]
    return "EV-%03d" % (max(nums, default=0) + 1)


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40] or "evidence"


def add(path: str, check: list[str], shows: str, kind: str | None, expires_days: int, by: str,
        private: str | None, target: str, today: dt.date | None = None, *, captured_by_kind: str,
        collector: dict | None = None) -> dict:
    today = today or dt.date.today()
    if captured_by_kind not in ADDED_BY:
        raise Refused(f"who added it must be one of {', '.join(ADDED_BY)}")
    if not shows.strip():
        raise Refused("--shows must say what the evidence shows")
    if not check:
        raise Refused("name at least one check it supports, with --check")
    for c in check:
        if not re.fullmatch(r"chk-[a-z0-9-]+", c):
            raise Refused(f"{c!r} is not a check id")
    if os.path.islink(path) or not os.path.isfile(path):
        raise Refused(f"{path} is not a regular file")
    size = os.path.getsize(path)
    if size > MAX_BYTES:
        raise Refused(f"{path} is {size // 1024 // 1024} MB; the limit is 10 MB")
    suffix = os.path.splitext(path)[1].lower()
    if suffix not in TEXT_SUFFIXES + IMAGE_SUFFIXES + OTHER_SUFFIXES:
        raise Refused(f"{suffix or 'a file with no extension'} is not a kind the locker takes "
                      "(PNG or JPEG images, PDF, or text: .md .txt .csv .json .yaml .html .xml .log)")
    kind = kind or ("screenshot" if suffix in IMAGE_SUFFIXES else "document")
    if kind not in KINDS:
        raise Refused(f"--kind must be one of {', '.join(KINDS)}")
    with open(path, "rb") as fh:
        data = fh.read()
    removed = []
    if suffix == ".png":
        data, removed = strip_png(data)
    elif suffix in (".jpg", ".jpeg"):
        data, removed = strip_jpeg(data)
    elif suffix in TEXT_SUFFIXES:
        found = text_credentials(data, os.path.basename(path))
        if found:
            raise Refused("it looks like it holds a credential (" + "; ".join(found[:5]) + "). Remove it, "
                          "rotate it if it was real, and add the file again")
    sha = hashlib.sha256(data).hexdigest()
    m = load_manifest(target)
    if any(x.get("sha256") == sha for x in m["items"]):
        raise Refused("this exact file is already in the locker")
    ev = next_id(m)
    item = {"id": ev, "kind": kind, "shows": shows.strip(), "checks": sorted(set(check)),
            "added_on": today.isoformat(), "expires": (today + dt.timedelta(days=expires_days)).isoformat(),
            "added_by": {"kind": captured_by_kind, "role": by}, "sha256": sha,
            "original_name": os.path.basename(path), "metadata_removed": removed}
    if collector:
        item["collector"] = collector
    if private:
        item["held_privately"] = private.strip()
    else:
        rel = os.path.join("evidence", "artifacts", slug(check[0]), f"{today.isoformat()}-{ev.lower()}-"
                           f"{slug(os.path.splitext(os.path.basename(path))[0])}{suffix}")
        os.makedirs(os.path.join(target, os.path.dirname(rel)), exist_ok=True)
        with open(os.path.join(target, rel), "wb") as fh:
            fh.write(data)
        item["file"] = rel.replace(os.sep, "/")
    m["items"].append(item)
    os.makedirs(os.path.join(target, os.path.dirname(MANIFEST)), exist_ok=True)
    with open(os.path.join(target, MANIFEST), "w", encoding="utf-8") as fh:
        json.dump(m, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    return item


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.strip().splitlines()[0])
    ap.add_argument("file")
    ap.add_argument("--check", action="append", default=[], help="a check it supports (repeat for more)")
    ap.add_argument("--shows", required=True, help="what it shows, in a sentence")
    ap.add_argument("--kind", choices=KINDS, help="default: screenshot for an image, document otherwise")
    ap.add_argument("--expires-days", type=int, default=365,
                    help="how long it counts (default 365; a settings screenshot is better at 90)")
    ap.add_argument("--added-by", required=True, choices=("human", "agent"),
                    help="who is adding it: a person, or an AI agent. Never assumed")
    ap.add_argument("--by", help="the role of the person, or the name of the agent as the AI inventory lists it "
                    "(default for a person: maintainer; required for an agent)")
    ap.add_argument("--private", metavar="WHERE", help="do not copy it; record its hash and where it is kept")
    ap.add_argument("--target", default=".", help="the system's repository (default: here)")
    a = ap.parse_args(argv)
    if a.expires_days < 1 or a.expires_days > 3 * 366:
        print("evidence_add: --expires-days must be between 1 and 1098", file=sys.stderr)
        return 2
    if a.added_by == "agent" and not (a.by or "").strip():
        print("evidence_add: an agent must be named, with --by", file=sys.stderr)
        return 2
    try:
        item = add(a.file, a.check, a.shows, a.kind, a.expires_days, a.by or "maintainer", a.private, a.target,
                   captured_by_kind=a.added_by)
    except Refused as exc:
        print(f"evidence_add: not added: {exc}", file=sys.stderr)
        return 1
    where = item.get("file") or f"held privately ({item['held_privately']})"
    print(f"added {item['id']}: {where}; counts until {item['expires']}"
          + (f"; removed {', '.join(item['metadata_removed'])}" if item["metadata_removed"] else ""))
    if item["original_name"].lower().endswith(".pdf"):
        print("note: a PDF keeps its own metadata (author, software); check it is fine to keep")
    print(f'cite it in the attestation\'s evidence as {{"artifact": "{item["id"]}"}}, then commit both')
    return 0


if __name__ == "__main__":
    sys.exit(main())
