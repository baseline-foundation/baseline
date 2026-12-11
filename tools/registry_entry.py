#!/usr/bin/env python3
"""
Build a Registry entry from an artifact.

    python3 tools/registry_entry.py artifact.json \
        --id blr-acme-api --artifact-url https://acme.example/baseline/artifact.json

The entry is a pointer to evidence, never a substitute for it: it carries the digest of
the artifact it describes, so a reader can confirm the entry and the file agree. It
expires on drift as well as on time — a new crosswalk version or a new commit supersedes
it, which is why stale_after defaults to 90 days rather than a year.
"""
from __future__ import annotations
import argparse, datetime as dt, hashlib, json, sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("artifact")
    ap.add_argument("--id", required=True)
    ap.add_argument("--artifact-url", required=True)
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


if __name__ == "__main__":
    sys.exit(main())
