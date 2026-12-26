#!/usr/bin/env python3
"""
OSCAL export for Baseline artifacts.

Turns one Baseline run into the three documents an assessor's toolchain expects,
in NIST OSCAL 1.2.x JSON:

  system-security-plan.json   what is in the boundary and how each control is
                              implemented, from baseline-scope.json
  assessment-plan.json        what was going to be tested and by which method,
                              derived from the check registry
  assessment-results.json     observations, findings and risks from this run

Why three: a SAR that cites no plan and no implementation statement is not
reviewable. The check registry *is* the assessment plan, and the implementation
statements the adopter writes *are* the SSP control-implementation — so both are
generated rather than asked for twice.

Control identifiers are normalised to the NIST catalog's form (AC-2 → ac-2,
IA-2(1) → ia-2.1). Frameworks with no OSCAL catalog — ISO 27001, SOC 2, HIPAA —
are carried as properties on each finding and observation rather than being
pretended into control-ids they do not have.

UUIDs are UUIDv5 derived from stable keys, so re-running against the same commit
produces the same identifiers and two runs can be diffed.

Standard library only.
"""

from __future__ import annotations

import json
import os
import re
import uuid

OSCAL_VERSION = "1.2.3"

# Namespace for properties OSCAL has no field for. Anything carried here is Baseline's
# own, and a consuming tool is free to ignore it — which is the point of a namespace.
BL_NS = "https://thebaselinefoundation.org/ns/oscal"
NS = uuid.UUID("5b1e9f3a-2c47-5d8a-9f6b-7a1c4e2d8b30")  # Baseline export namespace

# OSCAL assessment methods
METHOD_OSCAL = {"Test": "TEST", "Examine / Interview": "EXAMINE"}

# Baseline detail code -> OSCAL finding status. OSCAL offers only satisfied /
# not-satisfied, so a control scoped out is NOT given a finding at all: it is
# excluded from reviewed-controls with its justification, because reporting an
# untested control as "satisfied" would misstate the assessment.
FINDING_STATE = {
    "satisfied": "satisfied",
    "exception": "not-satisfied",
    "partial": "not-satisfied",
    "undetermined": "not-satisfied",
    "awaiting-attestation": "not-satisfied",
    "no-check-defined": "not-satisfied",
    # A deviation is an accepted finding, never a satisfied control. OSCAL carries the
    # acceptance on the risk (status deviation-approved), not on the finding.
    "deviation-accepted": "not-satisfied",
}

# OSCAL finding-status reason is a token; FedRAMP uses pass / fail / other.
REASON = {"exception": "fail", "partial": "fail", "deviation-accepted": "fail",
          "undetermined": "other", "awaiting-attestation": "other", "no-check-defined": "other"}

# Baseline implementation status -> OSCAL implementation-status state
IMPL_STATE = {"implemented": "implemented", "partial": "partial", "planned": "planned",
              "alternative": "alternative", "not-applicable": "not-applicable"}

# frameworks with a published OSCAL catalog we can emit control-ids against
OSCAL_CATALOGS = {"nist_800_53_r5", "nist_800_171_r3"}

# The RESOLVED baseline catalog, not the profile. NIST's published profile imports its
# catalog with ../.. relative hrefs, which consuming tools refuse to resolve for path
# traversal; the resolved catalog is self-contained and imports cleanly. Verified against
# compliance-trestle 5.2.2.
NIST_PROFILE_HREF = ("https://raw.githubusercontent.com/usnistgov/oscal-content/main/"
                     "nist.gov/SP800-53/rev5/json/"
                     "NIST_SP-800-53_rev5_MODERATE-baseline-resolved-profile_catalog.json")


def _affected(f: dict) -> str:
    """A finding's affected references, and those the system's facts rule out, as one sentence each."""
    aff = "; ".join(f"{k}: {', '.join(v)}" for k, v in sorted(f["affects"].items()))
    out = (f"Affected references: {aff}." if aff else
           "It affects no requirement that applies to this system; the control's check still failed.")
    ruled = "; ".join(f"{k}: {', '.join(v)}" for k, v in sorted((f.get("affects_ruled_out") or {}).items()))
    return out + (f" Ruled out by the system's facts: {ruled}." if ruled else "")


def u5(*parts) -> str:
    return str(uuid.uuid5(NS, "|".join(str(p) for p in parts)))


def norm_control_id(std: str, ref: str) -> str:
    """AC-2 -> ac-2 ; IA-2(1) -> ia-2.1 ; 03.01.01 stays as published."""
    if std == "nist_800_53_r5":
        m = re.match(r"^([A-Za-z]{2})-(\d+)(?:\((\d+)\))?$", ref.strip())
        if not m:
            return ref.strip().lower()
        fam, num, enh = m.groups()
        return f"{fam.lower()}-{num}" + (f".{enh}" if enh else "")
    if std == "nist_800_171_r3":
        return ref.strip()
    return ref.strip()


def metadata(title: str, last_modified: str, version: str, roles=None, parties=None):
    md = {
        "title": title,
        "last-modified": last_modified,
        "version": version,
        "oscal-version": OSCAL_VERSION,
    }
    if roles:
        md["roles"] = roles
    if parties:
        md["parties"] = parties
    return md


def _roles_and_parties(scope):
    roles, parties = [], []
    for r in scope.get("roles", []):
        roles.append({"id": r["id"], "title": r.get("title", r["id"])})
        if r.get("party"):
            parties.append({
                "uuid": u5("party", r["id"]),
                "type": "person",
                "name": r["party"],
            })
    if not roles:
        roles = [{"id": "system-owner", "title": "System owner"}]
    return roles, parties


def _selection(artifact, description):
    """include-controls for everything in scope; exclude-controls for anything
    scoped out, with the justifications recorded in the description."""
    include, exclude, why = set(), set(), []
    for c in artifact["controls"]:
        ids = {norm_control_id("nist_800_53_r5", r) for r in c["maps"].get("nist_800_53_r5", [])}
        if c["status_detail"] == "not-applicable":
            exclude |= ids
            why.append(f"{c['id']} ({', '.join(sorted(ids))}): "
                       + (c.get("justification") or "no justification recorded"))
        else:
            include |= ids
    include -= exclude
    sel = {"description": description + (" Excluded as not applicable — " + "; ".join(why) if why else "")}
    if include:
        sel["include-controls"] = [{"control-id": cid} for cid in sorted(include)]
    else:
        sel["include-all"] = {}
    if exclude:
        sel["exclude-controls"] = [{"control-id": cid} for cid in sorted(exclude)]
    return sel


def _framework_props(maps):
    """Carry every framework reference, including the ones with no OSCAL catalog."""
    props = []
    for std, refs in sorted(maps.items()):
        for ref in refs:
            props.append({"name": "framework-reference", "ns": "https://thebaselinefoundation.org/ns/oscal",
                          "value": ref, "class": std})
    return props


# ------------------------------------------------------------------ SSP

def _deviation_bits(devs, finding_id):
    """OSCAL's risk object has no remarks field. The correct home for 'who accepted this,
    when, and why' is a risk-log entry with a status change — which is also a better
    record than a free-text note. One entry per deviation behind the finding.

    Each entry's UUID is seeded with the finding, the deviation's own scope and its
    declaration. Until 0.8.1 it was seeded with who declared it and when only, so two
    deviations one person declared on one day got the same UUID and the package failed
    validation (found by an adopter, whose workaround was to misstate a date)."""
    dev = devs[0]
    props = [{"name": "deviation-type", "ns": "https://thebaselinefoundation.org/ns/oscal",
              "value": dev["type"]},
             {"name": "deviation-declared-by", "ns": "https://thebaselinefoundation.org/ns/oscal",
              "value": dev["declared_by"]},
             {"name": "deviation-expires", "value": dev["expires"]}]
    entries = []
    for i, d in enumerate(devs):
        scope = "|".join(sorted(map(str, d.get("paths") or []))) + "#" + "|".join(sorted(map(str, d.get("matches") or [])))
        entries.append({
            "uuid": u5("risklog", finding_id, i, d.get("check", ""), scope, d["type"],
                       d["declared_by"], d["declared_on"], d["expires"], d["justification"]),
            "title": "Deviation accepted",
            "description": d["justification"],
            "start": d["declared_on"] + "T00:00:00Z",
            "status-change": "deviation-approved",
            "remarks": (f"Declared by {d['declared_by']} on {d['declared_on']}, expiring "
                        f"{d['expires']}. The underlying check result and its evidence are "
                        f"unchanged and remain in this record; the control is not satisfied."),
        })
    return props, {"entries": entries}


def build_ssp(artifact, scope):
    subject = artifact["subject"]
    run = artifact["run"]
    roles, parties = _roles_and_parties(scope)
    system = scope.get("system", {})
    impl = scope.get("implementation", {})

    components = []
    for c in subject.get("components", []) or [{"name": subject["name"], "type": "software",
                                                "description": subject.get("boundary", "")}]:
        components.append({
            "uuid": u5("component", c.get("name")),
            "type": c.get("type", "software"),
            "title": c.get("name", "component"),
            "description": c.get("description", ""),
            "status": {"state": "operational"},
        })

    info_types = system.get("information_types") or [{
        "title": "Undeclared",
        "description": ("No information types declared. An assessor will ask what data this "
                        "system holds; record it in baseline-scope.json."),
    }]
    for it in info_types:
        it.setdefault("uuid", u5("infotype", it["title"]))

    implemented = []
    for control in artifact["controls"]:
        statement = impl.get(control["id"], {})
        ids_53 = [norm_control_id("nist_800_53_r5", r)
                  for r in control["maps"].get("nist_800_53_r5", [])]
        for cid in ids_53:
            entry = {
                "uuid": u5("ir", control["id"], cid),
                "control-id": cid,
                "props": [{"name": "baseline-control", "ns": "https://thebaselinefoundation.org/ns/oscal",
                           "value": control["id"]}] + _framework_props(control["maps"]),
                "remarks": (("Not applicable to this boundary. " + control["justification"])
                            if control["status_detail"] == "not-applicable" and control.get("justification")
                            else statement.get("statement"))
                or (f"No implementation statement recorded for {control['id']} "
                    f"({control['title']}). The Baseline artifact records how it was tested, "
                    f"not how it is implemented."),
            }
            status = statement.get("status")
            if control["status_detail"] == "not-applicable":
                status = "not-applicable"
            if status in IMPL_STATE:
                entry["props"].append({"name": "implementation-status",
                                       "value": IMPL_STATE[status]})
            if statement.get("responsible_role"):
                entry["responsible-roles"] = [{"role-id": statement["responsible_role"]}]
            if statement.get("components"):
                entry["by-components"] = [{
                    "component-uuid": u5("component", name),
                    "uuid": u5("bycomp", control["id"], cid, name),
                    "description": statement.get("statement", ""),
                } for name in statement["components"]]
            implemented.append(entry)

    return {"system-security-plan": {
        "uuid": u5("ssp", subject["name"], subject.get("commit", "")),
        "metadata": metadata(f"{subject['name']} — system security plan (Baseline-generated)",
                             run["finished"], artifact["baseline"]["crosswalk_version"],
                             roles, parties),
        "import-profile": {"href": system.get("profile_href") or NIST_PROFILE_HREF},
        "system-characteristics": {
            "system-ids": [{"id": subject["name"], "identifier-type": "https://thebaselinefoundation.org/ns/oscal"}],
            "system-name": subject["name"],
            "description": subject.get("boundary") or "No boundary declared.",
            "security-sensitivity-level": system.get("sensitivity", "moderate"),
            "system-information": {"information-types": info_types},
            "security-impact-level": system.get("impact_level", {
                "security-objective-confidentiality": "moderate",
                "security-objective-integrity": "moderate",
                "security-objective-availability": "moderate",
            }),
            "status": {"state": system.get("status", "operational")},
            "authorization-boundary": {"description": subject.get("boundary") or "No boundary declared."},
        },
        "system-implementation": {
            "users": [{"uuid": u5("user", r["id"]), "title": r["title"], "role-ids": [r["id"]]}
                      for r in roles],
            "components": components,
        },
        "control-implementation": {
            "description": ("Control implementation statements recorded by the system owner in "
                            "baseline-scope.json, indexed by the Baseline crosswalk. Where a "
                            "statement is absent the entry says so rather than implying one."),
            "implemented-requirements": implemented,
        },
    }}


# ------------------------------------------------------------- assessment plan

def build_assessment_plan(artifact, checks_by_id):
    run = artifact["run"]
    subject = artifact["subject"]
    control_ids = sorted({norm_control_id("nist_800_53_r5", r)
                          for c in artifact["controls"]
                          for r in c["maps"].get("nist_800_53_r5", [])})

    activities = []
    for r in artifact["checks"]:
        chk = checks_by_id.get(r["id"], {})
        activities.append({
            "uuid": u5("activity", r["id"]),
            "title": r["title"],
            "description": r.get("objective") or r["title"],
            "props": [{"name": "method", "value": METHOD_OSCAL.get(r["method"], "TEST")},
                      {"name": "baseline-check", "ns": "https://thebaselinefoundation.org/ns/oscal",
                       "value": r["id"]},
                      {"name": "severity", "value": chk.get("severity", "moderate")}],
            "steps": [{
                "uuid": u5("step", r["id"]),
                "title": "Execute" if r["kind"] == "deterministic" else "Obtain attestation",
                "description": ((chk.get("run") or {}).get("command")
                                or chk.get("question") or r["title"]),
            }],
        })
        ids = [{"control-id": norm_control_id("nist_800_53_r5", ref)}
               for bl in r["controls"]
               for ref in next((c["maps"].get("nist_800_53_r5", [])
                                for c in artifact["controls"] if c["id"] == bl), [])]
        if ids:
            activities[-1]["related-controls"] = {"control-selections": [{"include-controls": ids}]}

    return {"assessment-plan": {
        "uuid": u5("ap", subject["name"], run["started"]),
        "metadata": metadata(f"{subject['name']} — assessment plan (Baseline check registry)",
                             run["finished"], artifact["baseline"]["crosswalk_version"]),
        "import-ssp": {"href": "./system-security-plan.json"},
        "local-definitions": {"activities": activities},
        "terms-and-conditions": {"parts": [{
            "uuid": u5("terms", subject["name"]),
            "name": "method",
            "title": "Method and limitations",
            "prose": ("Automated checks are executed against the finished repository from outside "
                      "the build, as a separate process. Judgment items are decided by a named "
                      "human with cited evidence, never by the validator. A check that cannot run "
                      "is recorded as not satisfied with reason 'undetermined' — never as a pass. "
                      "This plan tests the state of code and configuration at one commit; it does "
                      "not establish operating effectiveness over a period."),
        }]},
        "reviewed-controls": {"control-selections": [
            _selection(artifact, "Controls reachable through the Baseline crosswalk at the version named in metadata.")]},
        "assessment-subjects": [{
            "type": "component",
            "description": subject.get("boundary") or "No boundary declared.",
            "include-all": {},
        }],
    }}


# ---------------------------------------------------------- assessment results

def build_assessment_results(artifact):
    run = artifact["run"]
    subject = artifact["subject"]
    ev_by_id = {e["id"]: e for e in artifact["evidence_index"]}

    observations = []
    for r in artifact["checks"]:
        rel = []
        for eid in r["evidence_ids"]:
            e = ev_by_id[eid]
            rel.append({
                "description": f"{e['type']} from {e['source']}",
                "props": [{"name": "evidence-id", "ns": "https://thebaselinefoundation.org/ns/oscal", "value": eid},
                          {"name": "sha-256", "value": e["sha256"]},
                          {"name": "collected", "value": e["collected"]},
                          {"name": "retention-days", "value": str(e.get("retention_days", 400))}],
            })
        obs = {
            "uuid": u5("obs", r["id"], run["started"]),
            "title": r["title"],
            "description": r.get("objective") or r["title"],
            "methods": [METHOD_OSCAL.get(r["method"], "TEST")],
            "types": ["control-objective"],
            "props": [{"name": "baseline-check", "ns": "https://thebaselinefoundation.org/ns/oscal", "value": r["id"]},
                      {"name": "baseline-result", "ns": "https://thebaselinefoundation.org/ns/oscal", "value": r["status"]}],
            "collected": run["finished"],
        }
        if rel:
            obs["relevant-evidence"] = rel
        if r.get("attested_by"):
            obs["props"].append({"name": "attested-by", "ns": "https://thebaselinefoundation.org/ns/oscal",
                                 "value": r["attested_by"]})
            obs["props"].append({"name": "attested-on", "value": r["attested_on"]})
        observations.append(obs)

    obs_uuid_by_check = {r["id"]: u5("obs", r["id"], run["started"]) for r in artifact["checks"]}

    risks = []
    for f in artifact["findings"]:
        dev = (f.get("deviation") or [None])[0]
        risks.append({
            "uuid": u5("risk", f["id"], run["started"]),
            "title": f"{f['control']} — {f['control_title']}",
            "description": f["condition"],
            "statement": (f"Control {f['control']} reported an exception. " + _affected(f)),
            "props": [{"name": "severity", "value": f["severity"]},
                      {"name": "baseline-finding", "ns": "https://thebaselinefoundation.org/ns/oscal", "value": f["id"]}],
            "status": "deviation-approved" if dev else "open",
            "deadline": f["due"] + "T00:00:00Z",
            "related-observations": [{"observation-uuid": obs_uuid_by_check[c]}
                                     for c in f["failed_checks"] if c in obs_uuid_by_check],
            "remediations": [{
                "uuid": u5("remediation", f["id"]),
                "lifecycle": "recommendation",
                "title": f"Remediate {f['control']}",
                "description": (f"Close the condition evidenced by {', '.join(f['failed_checks'])} and "
                                f"re-run the validator. Owner: {f['owner']}. Due {f['due']}."),
            }],
        })
        if dev:
            extra_props, risk_log = _deviation_bits(f["deviation"], f["id"])
            risks[-1]["props"] = risks[-1]["props"] + extra_props
            risks[-1]["risk-log"] = risk_log
    risk_uuid_by_finding = {f["id"]: u5("risk", f["id"], run["started"]) for f in artifact["findings"]}

    findings = []
    for control in artifact["controls"]:
        if control["status_detail"] == "not-applicable":
            continue                      # excluded from the selection instead
        state = FINDING_STATE[control["status_detail"]]
        reason = REASON.get(control["status_detail"])
        # A reference the system's facts rule out is not assessed as a finding: the record says it does
        # not apply (standards[...].references[...].not_applicable_because), and the export follows it.
        refs53 = (artifact.get("standards", {}).get("nist_800_53_r5", {}).get("references") or {})
        ids_53 = [norm_control_id("nist_800_53_r5", r) for r in control["maps"].get("nist_800_53_r5", [])
                  if (refs53.get(r) or {}).get("status_detail") != "not-applicable"]
        for cid in ids_53:
            target = {
                "type": "objective-id",
                "target-id": f"{cid}_obj",
                "title": control["title"],
                "status": {"state": state},
            }
            if reason:
                target["status"]["reason"] = reason
            if control["status_detail"] == "no-check-defined":
                target["status"]["remarks"] = ("No check in the Baseline registry covers this control. "
                                               "This is a gap in the assessment tooling, not a defect "
                                               "found in the system.")
            elif control["status_detail"] == "awaiting-attestation":
                target["status"]["remarks"] = "Judgment item with no valid attestation at the time of the run."
            elif control["status_detail"] == "deviation-accepted":
                target["status"]["remarks"] = ("The check failed and a named person accepted the "
                                               "result as a recorded deviation. The control is not "
                                               "satisfied; see the related risk for the "
                                               "justification and its expiry.")
            fnd = {
                "uuid": u5("finding", control["id"], cid, run["started"]),
                "title": f"{cid} — {control['title']}",
                "description": control.get("intent") or control["title"],
                "props": [{"name": "baseline-control", "ns": "https://thebaselinefoundation.org/ns/oscal",
                           "value": control["id"]},
                          {"name": "baseline-result", "ns": "https://thebaselinefoundation.org/ns/oscal",
                           "value": control["status_detail"]}] + _framework_props(control["maps"]),
                "target": target,
                "related-observations": [{"observation-uuid": obs_uuid_by_check[c]}
                                         for c in control["checks"] if c in obs_uuid_by_check],
            }
            related_risk = [risk_uuid_by_finding[f["id"]] for f in artifact["findings"]
                            if f["control"] == control["id"]]
            if related_risk:
                fnd["related-risks"] = [{"risk-uuid": r} for r in related_risk]
            findings.append(fnd)

    control_ids = sorted({norm_control_id("nist_800_53_r5", r)
                          for c in artifact["controls"]
                          for r in c["maps"].get("nist_800_53_r5", [])})

    result = {
        "uuid": u5("result", subject["name"], run["started"]),
        "title": "Baseline validator run",
        "description": (f"Automated and attested assessment of {subject['name']} at commit "
                        f"{subject.get('commit') or 'unknown'}, executed "
                        f"{run['executor']['type']}. Coverage: {run['coverage']}."),
        "start": run["started"],
        "end": run["finished"],
        "props": [{"name": "baseline-tier", "ns": "https://thebaselinefoundation.org/ns/oscal",
                   "value": artifact["baseline"]["tier"]},
                  {"name": "crosswalk-status", "ns": "https://thebaselinefoundation.org/ns/oscal",
                   "value": artifact["baseline"]["crosswalk_status"]}],
        "links": [{"href": "./artifact.json", "rel": "source", "media-type": "application/json",
                   "text": ("Baseline artifact this result was generated from. It carries the "
                            "frameworks with no OSCAL catalog — ISO/IEC 27001, SOC 2, the HIPAA "
                            "Security Rule — which appear here only as properties.")}],
        "reviewed-controls": {"control-selections": [
            _selection(artifact, "Controls reachable through the Baseline crosswalk.")]},
        "observations": observations,
        "findings": findings,
    }
    if risks:
        result["risks"] = risks

    return {"assessment-results": {
        "uuid": u5("ar", subject["name"], run["started"]),
        "metadata": metadata(f"{subject['name']} — assessment results (Baseline)",
                             run["finished"], artifact["baseline"]["crosswalk_version"]),
        "import-ap": {"href": "./assessment-plan.json"},
        "results": [result],
    }}


# ------------------------------------------------------------------ POA&M

def build_poam(artifact):
    """A plan-of-action-and-milestones built from the same findings, so the corrective
    actions an assessor tracks are not maintained separately from the assessment."""
    run = artifact["run"]
    subject = artifact["subject"]
    ev_by_id = {e["id"]: e for e in artifact["evidence_index"]}

    observations, risks, items = [], [], []
    seen_obs = {}
    for f in artifact["findings"]:
        dev = (f.get("deviation") or [None])[0]
        risk_uuid = u5("risk", f["id"], run["started"])
        obs_uuids = []
        for check_id in f["failed_checks"]:
            obs_uuid = u5("obs", check_id, run["started"])
            obs_uuids.append(obs_uuid)
            rel = []
            for eid in f["evidence_ids"]:
                e = ev_by_id.get(eid)
                if not e or e["supports_check"] != check_id:
                    continue
                rel.append({"description": f"{e['type']} from {e['source']}",
                            "props": [{"name": "evidence-id", "ns": "https://thebaselinefoundation.org/ns/oscal", "value": eid},
                                      {"name": "sha-256", "value": e["sha256"]}]})
            # One check can serve several controls. Its observation is recorded once and each
            # control's risk points to it; until 0.8.1 a second failing control repeated it
            # under the same UUID and the package failed validation.
            if obs_uuid in seen_obs:
                seen_obs[obs_uuid]["description"] += f" It also bears on {f['control']}."
                continue
            obs = {"uuid": obs_uuid, "title": check_id,
                   "description": f"Check {check_id} reported a failure for {f['control']}.",
                   "methods": ["TEST"], "collected": run["finished"]}
            if rel:
                obs["relevant-evidence"] = rel
            observations.append(obs)
            seen_obs[obs_uuid] = obs

        risks.append({
            "uuid": risk_uuid,
            "title": f"{f['control']} — {f['control_title']}",
            "description": f["condition"],
            "statement": _affected(f),
            "props": [{"name": "severity", "value": f["severity"]}],
            "status": "deviation-approved" if dev else "open",
            "deadline": f["due"] + "T00:00:00Z",
        })
        if dev:
            extra_props, risk_log = _deviation_bits(f["deviation"], f["id"])
            risks[-1]["props"] = risks[-1]["props"] + extra_props
            risks[-1]["risk-log"] = risk_log
        items.append({
            "uuid": u5("poam-item", f["id"], run["started"]),
            "title": f"{f['id']} — {f['control']}",
            "description": ((f"{f['condition']} Accepted as a {dev['type']} deviation by "
                             f"{dev['declared_by']} until {dev['expires']}; re-assess on expiry."
                             ) if dev else
                            (f"{f['condition']} Remediate and re-run the validator. "
                             f"Severity {f['severity']}; due {f['due']}.")),
            # OSCAL's poam-item carries no responsible-party field — ownership belongs to a
            # remediation task on the associated risk, which this export does not yet emit.
            # Rather than invent a field the models reject, the owner travels as namespaced
            # properties, the same way frameworks with no OSCAL catalog do. The role id and
            # party uuid resolve against metadata, so a consuming tool can still follow them.
            "props": ([{"name": "severity", "value": f["severity"]},
                       {"name": "owner", "ns": BL_NS, "value": f["owner"]},
                       {"name": "opened", "value": f["opened"]},
                       {"name": "scheduled-completion-date", "value": f["due"]},
                       {"name": "baseline-control", "ns": BL_NS, "value": f["control"]}]
                      + ([{"name": "responsible-role-id", "ns": BL_NS, "value": f["owner_role"]},
                          {"name": "responsible-party-uuid", "ns": BL_NS,
                           "value": u5("party", f["owner_role"])}]
                         if f.get("owner_role") and f.get("owner_party") else [])),
            "related-observations": [{"observation-uuid": o} for o in obs_uuids],
            "related-risks": [{"risk-uuid": risk_uuid}],
        })

    if not items:
        items = [{
            "uuid": u5("poam-item", "none", run["started"]),
            "title": "No open corrective actions",
            "description": ("This run identified no exceptions in the controls that were tested. "
                            "Controls not tested are listed in the assessment results as not "
                            "satisfied with reason 'other'; they are not corrective actions."),
        }]

    doc = {"plan-of-action-and-milestones": {
        "uuid": u5("poam", subject["name"], run["started"]),
        "metadata": metadata(f"{subject['name']} — plan of action and milestones (Baseline)",
                             run["finished"], artifact["baseline"]["crosswalk_version"],
                             *_roles_and_parties({"roles": subject.get("roles", [])})),
        "import-ssp": {"href": "./system-security-plan.json"},
        "system-id": {"id": subject["name"],
                      "identifier-type": "https://thebaselinefoundation.org/ns/oscal"},
        "poam-items": items,
    }}
    body = doc["plan-of-action-and-milestones"]
    if observations:
        body["observations"] = observations
    if risks:
        body["risks"] = risks
    return doc


# ------------------------------------------------------------------ structural check

REQUIRED = {
    "plan-of-action-and-milestones": ["uuid", "metadata", "poam-items"],
    "system-security-plan": ["uuid", "metadata", "import-profile", "system-characteristics",
                             "system-implementation", "control-implementation"],
    "assessment-plan": ["uuid", "metadata", "import-ssp", "reviewed-controls"],
    "assessment-results": ["uuid", "metadata", "import-ap", "results"],
}
UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[45][0-9A-Fa-f]{3}-[89ABab][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$")


def selfcheck(doc):
    """Cheap structural gate so malformed OSCAL never ships silently.
    This is NOT schema validation — CI runs the real thing."""
    problems = []
    root = next(iter(doc))
    body = doc[root]
    for key in REQUIRED.get(root, []):
        if key not in body:
            problems.append(f"{root}: missing required '{key}'")
    md = body.get("metadata", {})
    for key in ("title", "last-modified", "version", "oscal-version"):
        if not md.get(key):
            problems.append(f"{root}.metadata: missing '{key}'")

    def walk(node, path=""):
        if isinstance(node, dict):
            for k, v in node.items():
                if k.endswith("uuid") or k == "uuid":
                    if isinstance(v, str) and not UUID_RE.match(v):
                        problems.append(f"{path}.{k}: not an OSCAL uuid: {v}")
                if isinstance(v, list) and not v:
                    problems.append(f"{path}.{k}: empty array — OSCAL arrays require at least one item")
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")

    walk(body, root)
    return problems


def prune(node):
    """OSCAL arrays are all minItems=1, so an empty list is never valid — drop the key
    rather than emitting []. Empty objects are left alone: include-all is {} by design."""
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            if v is None or (isinstance(v, list) and not v):
                continue
            out[k] = prune(v)
        return out
    if isinstance(node, list):
        return [prune(v) for v in node]
    return node


def export(artifact, scope, checks_by_id, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    docs = {
        "system-security-plan.json": prune(build_ssp(artifact, scope)),
        "assessment-plan.json": prune(build_assessment_plan(artifact, checks_by_id)),
        "assessment-results.json": prune(build_assessment_results(artifact)),
        "plan-of-action-and-milestones.json": prune(build_poam(artifact)),
    }
    problems = []
    for name, doc in docs.items():
        problems += [f"{name}: {p}" for p in selfcheck(doc)]
        with open(os.path.join(out_dir, name), "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
    return list(docs), problems
