#!/usr/bin/env python3
"""
Build a Registry entry from an artifact.

Unlisted (the default for an organization's system, registry 0.3.0):

    python3 tools/registry_entry.py artifact.json --unlisted --registry registry

writes registry/unlisted/<key>.json, a summary that names nothing: no organization, system,
boundary or framework, only the tier, dates, versions, result counts and the artifact's
SHA-256. The key is the SHA-256 of a random ID the tool prints once. Keep the ID private and
give it to whoever should look the entry up (an auditor, a customer); the Registry page hashes
it and fetches the entry. Nothing published, and nothing in the repository, contains the ID.

Listed (the Foundation's own record, or a system whose owner wants it public):

    python3 tools/registry_entry.py artifact.json \
        --id blr-acme-api --artifact-url https://acme.example/baseline/artifact.json

The entry is a pointer to evidence, never a substitute for it: it carries the digest of
the artifact it describes, so a reader can confirm the entry and the file agree. It
expires on drift as well as on time — a new crosswalk version or a new commit supersedes
it, which is why stale_after defaults to 90 days rather than a year.
"""
from __future__ import annotations
import argparse, datetime as dt, hashlib, json, os, re, secrets, sys

UNLISTED_ID = re.compile(r"^blr-u-[0-9a-f]{32}$")


def lookup_key(registry_id: str) -> str:
    """The name an unlisted entry is published under: the SHA-256 of its ID."""
    return hashlib.sha256(registry_id.strip().encode("utf-8")).hexdigest()


def recount(registry: str) -> dict:
    """Rewrite index.json's count of unlisted entries from the files present, so the count
    can never drift from what is published. Returns the index."""
    path = os.path.join(registry, "index.json")
    idx = json.load(open(path))
    folder = os.path.join(registry, "unlisted")
    rows = []
    for fn in sorted(os.listdir(folder)) if os.path.isdir(folder) else []:
        if re.fullmatch(r"[0-9a-f]{64}\.json", fn):
            e = json.load(open(os.path.join(folder, fn)))
            rows.append({"stale_after": e["stale_after"]})
    rows.sort(key=lambda r: r["stale_after"])
    idx["unlisted"] = rows
    idx["systems_registered"] = len(idx.get("entries", [])) + len(rows)
    open(path, "w").write(json.dumps(idx, indent=2, ensure_ascii=False) + "\n")
    return idx


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("artifact")
    ap.add_argument("--id", default="", help="listed: blr-<name>; unlisted: leave empty and one is made")
    ap.add_argument("--artifact-url", default="")
    ap.add_argument("--unlisted", action="store_true",
                    help="write a summary that names nothing, keyed by the SHA-256 of a private ID")
    ap.add_argument("--registry", default="registry", help="with --unlisted: the registry folder to write into")
    ap.add_argument("--report-url", default="")
    ap.add_argument("--oscal-url", default="")
    ap.add_argument("--organization", default="")
    ap.add_argument("--valid-days", type=int, default=90)
    ap.add_argument("--out", default="registry-entry.json")
    args = ap.parse_args()

    raw = open(args.artifact, "rb").read()
    a = json.loads(raw)
    counts = {}
    for c in a["controls"]:
        counts[c["status_detail"]] = counts.get(c["status_detail"], 0) + 1
    if args.unlisted:
        return unlisted(args, a, raw, counts)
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
        # One line per outcome the Protocol distinguishes, and no bucket that merges two
        # of them. The old summary folded "not applicable" — a justified exclusion the
        # organization signed — into "not tested", and dropped accepted deviations
        # entirely, so the numbers did not add up to the control count. A registry that
        # cannot be arithmetically checked is decoration.
        "summary": {
            "controls": len(a["controls"]),
            "satisfied": counts.get("satisfied", 0),
            "exceptions": counts.get("exception", 0) + counts.get("partial", 0),
            "deviations_accepted": counts.get("deviation-accepted", 0),
            "not_applicable": counts.get("not-applicable", 0),
            "awaiting_attestation": counts.get("awaiting-attestation", 0),
            "not_tested": counts.get("undetermined", 0),
            "no_check_defined": counts.get("no-check-defined", 0),
            "frameworks": sorted(a["standards"]),
        },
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
    tally = (s["satisfied"] + s["exceptions"] + s["deviations_accepted"] + s["not_applicable"]
             + s["awaiting_attestation"] + s["not_tested"] + s["no_check_defined"])
    if tally != s["controls"]:
        print(f"error: the summary accounts for {tally} controls but the artifact has "
              f"{s['controls']}. A registry entry whose numbers do not add up is worse "
              f"than none; fix the mapping rather than publishing it.", file=sys.stderr)
        return 1

    json.dump(entry, open(args.out, "w"), indent=2)
    open(args.out, "a").write("\n")
    print(f"{entry['id']}: {entry['summary']['satisfied']} satisfied, "
          f"{entry['summary']['exceptions']} exception(s), stale after {entry['stale_after']} → {args.out}",
          file=sys.stderr)
    return 0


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


def unlisted(args, a, raw, counts) -> int:
    rid = args.id.strip() or "blr-u-" + secrets.token_hex(16)
    if not UNLISTED_ID.match(rid):
        print("error: an unlisted ID is blr-u- followed by 32 lowercase hexadecimal characters; leave --id "
              "empty and the tool makes one", file=sys.stderr)
        return 2
    key = lookup_key(rid)
    if a["baseline"]["tier"] != "attested":
        print("error: only Attested entries can be unlisted today; a Certified entry carries its assessor",
              file=sys.stderr)
        return 2
    s = summary_of(a, counts)
    if sum(v for k, v in s.items() if k != "controls") != s["controls"]:
        print("error: the summary does not add up to the control count; fix the mapping rather than "
              "publishing it", file=sys.stderr)
        return 1
    finished = dt.date.fromisoformat(a["run"]["finished"][:10])
    entry = {
        "key": key,
        "tier": a["baseline"]["tier"],
        "run_on": str(finished),
        "registered_on": str(dt.datetime.now(dt.timezone.utc).date()),
        "artifact_sha256": hashlib.sha256(raw).hexdigest(),
        "protocol_version": a["baseline"]["protocol_version"],
        "crosswalk_version": a["baseline"]["crosswalk_version"],
        "crosswalk_status": a["baseline"].get("crosswalk_status", "seed"),
        "executor_type": (a["run"].get("executor") or {}).get("type", "self-hosted"),
        "summary": s,
        "stale_after": str(finished + dt.timedelta(days=args.valid_days)),
    }
    folder = os.path.join(args.registry, "unlisted")
    os.makedirs(folder, exist_ok=True)
    out = os.path.join(folder, key + ".json")
    open(out, "w").write(json.dumps(entry, indent=2) + "\n")
    if os.path.isfile(os.path.join(args.registry, "index.json")):
        recount(args.registry)
    print(f"wrote {out}: {s['satisfied']} satisfied, {s['exceptions']} exception(s), stale after "
          f"{entry['stale_after']}", file=sys.stderr)
    print(f"Registry ID (keep it private; share it only with whoever should look the entry up): {rid}",
          file=sys.stderr)
    print("Send the entry file, never the ID, to the Foundation to publish it.", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
