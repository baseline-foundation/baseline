# Baseline

**One run. Seven standards. Every answer cited.** Baseline is a free, open-source toolkit.
It reads your code repository, works out which security and AI-governance requirements apply
to you, checks what a script can check, asks a person the rest, and writes the record each
auditor expects. It shows your evidence; it doesn't certify you.

**Status:** pre-1.0. The mappings are AI-drafted proposals, not yet reviewed by an
independent, qualified assessor. There is one maintainer, and no outside adopter is on the
current version yet. The record format may still change before 1.0.

This repository is both the published site at <https://thebaselinefoundation.org> and
the adoption kit. Everything here is free to use, fork and run. Nothing in it requires
a relationship with the Baseline Foundation.

---

## Start here

| You want to | Read / fetch |
|---|---|
| Understand the method | [`spec/baseline-protocol-v0.1.md`](spec/baseline-protocol-v0.1.md) |
| Get the control mappings | [`catalog/crosswalk.json`](catalog/crosswalk.json) — 84 controls covering every counted requirement in 7 frameworks, including AI · [one-page summary](coverage/) |
| Know what it is pinned to | [`catalog/upstream.json`](catalog/upstream.json) |
| Write your own checks | [`schema/check.schema.json`](schema/check.schema.json) · [`checks/`](checks/) |
| Consume artifacts in a tool | [`schema/artifact.schema.json`](schema/artifact.schema.json) |
| Run it today | [`ADOPTING.md`](ADOPTING.md) |
| See the output an assessor gets | [`examples/example-report.md`](examples/example-report.md) · [`examples/oscal/`](examples/oscal/) |
| Give an ISO 27001 auditor a Statement of Applicability | `--auditor-output iso_27001` · [`examples/iso_27001-statement-of-applicability.md`](examples/iso_27001-statement-of-applicability.md) |
| Give an ISO 42001 (AI management) auditor a Statement of Applicability | `--auditor-output iso_42001` · [`examples/iso_42001-statement-of-applicability.md`](examples/iso_42001-statement-of-applicability.md) |
| Give a SOC 2 service auditor a controls matrix | `--auditor-output soc2` · [`examples/soc2-controls-matrix.md`](examples/soc2-controls-matrix.md) |
| Give a HIPAA reviewer a safeguard matrix | `--auditor-output hipaa` · [`examples/hipaa-safeguard-matrix.md`](examples/hipaa-safeguard-matrix.md) |
| Find the five controls to work on next | `tools/baseline_next.py artifact.json` · [`templates/remediation/`](templates/remediation/README.md) |
| See where a system stands at a glance, and save each standard's auditor report | `tools/baseline_dashboard.py artifact.json dashboard.html --target .` · [`examples/example-dashboard.html`](examples/example-dashboard.html) |
| Give a federal or DoD assessor an SSP summary and POA&M | `--auditor-output nist_800_53` or `nist_800_171` · [`examples/nist_800_53-ssp-and-poam.md`](examples/nist_800_53-ssp-and-poam.md), [`examples/nist_800_171-ssp-and-poam.md`](examples/nist_800_171-ssp-and-poam.md) |
| Show an AI RMF profile | `--auditor-output nist_ai_rmf` · [`examples/nist_ai_rmf-profile.md`](examples/nist_ai_rmf-profile.md) |
| Map your evidence for ISO 9001:2026 | `--auditor-output iso_9001` · [`examples/iso_9001-evidence-map.md`](examples/iso_9001-evidence-map.md) · [`templates/management-system/`](templates/management-system/) |
| Keep the evidence a person vouches for, tied to the exact file | `tools/evidence_add.py FILE --check CHECK --shows "..." --added-by human\|agent` · `tools/collect_github.py` · [ADOPTING §4b](ADOPTING.md#4b-evidence-a-person-vouches-for-the-locker) |
| Set what your record says beside what AWS says | `tools/collect_aws.py` · [ADOPTING §4b](ADOPTING.md#if-the-system-runs-on-aws) |
| Look up a registered system | [`registry/`](registry/) |
| Know what changed since last time | [`tools/baseline-diff.py`](https://github.com/baseline-foundation/baseline/blob/main/tools/baseline-diff.py) |
| Check the OSCAL output yourself | [`tools/validate_oscal.py`](https://github.com/baseline-foundation/baseline/blob/main/tools/validate_oscal.py) |
| Run everything at once | `bash tools/selftest.sh` |
| Discover everything programmatically | [`/.well-known/baseline.json`](.well-known/baseline.json) |
| Use the marks | [`brand/BRAND.md`](brand/BRAND.md) |

## Run it in two minutes

```bash
git clone https://github.com/baseline-foundation/baseline.git
cd /path/to/your/project
python3 /path/to/baseline/tools/baseline-validate.py \
  --target . \
  --subject "my-service" \
  --boundary "Production API and its datastore" \
  --out artifact.json --report report.md
```

No dependencies beyond Python 3.9. The validator runs the check registry against your
repository, rolls results up to controls and then to every standard those controls map
to, and writes a structured artifact plus a readable report.

It exits non-zero when a control fails, so it works as a CI gate. Add `--oscal-dir oscal/`
to also emit a NIST OSCAL 1.2.x package — system-security-plan, assessment-plan and
assessment-results — so the run drops straight into an assessor's toolchain.

## AI governance is in the same crosswalk

Ten controls (`BL-AI-01` … `BL-AI-10`) cover AI system inventory, model and prompt change
control, provider credentials, adversarial testing, guardrail logging, supplier
classification, shadow-AI discovery, AI incident exercises, acceptable use, and training
data provenance — mapped to ISO/IEC 42001 Annex A, the NIST AI RMF, and the existing SOC 2
common criteria that an examination applies to AI.

There are no AI-specific Trust Services Criteria: AICPA TQA 9561 (September 2026) addressed
AI in SOC examinations without changing the criteria, so the SOC 2 references here are the
ordinary CC references an examiner now applies to AI systems. ISO/IEC 42001 certification
is issued only by bodies accredited under ISO/IEC 42006 — Baseline evidences the controls,
it does not certify them.

## What this is not

- **Not a certification.** Baseline is not an accreditation body. Coverage counts are
  not a compliance verdict, and no output here says "compliant with X".
- **Not an independence claim.** Running open-source software yourself does not make
  the result independent. Independence is a property of who controls execution and
  reporting — see §4 of the Protocol.
- **Not assessment-grade yet.** The crosswalk ships as `seed`: a runnable starting
  point that needs review against the authoritative sources before anyone relies on it.

## What is free, and what is not

Free, forever, no account required: the Protocol, the crosswalk, the schemas, the check
registry, the reference validator, and the **Baseline Self-run** mark for systems that run it.

Commercial and planned, not yet available, and meant to fund the Foundation: **Baseline Cloud** (execution and reporting
from infrastructure the assessed organization does not control — the structural basis
for an independence claim), **Partner Network** assessor sign-off where a standard
legally requires a human opinion, and enterprise Registry services. Those buy
independence and human judgment. They do not buy access to the method.

## Keeping current

`catalog/upstream.json` pins every upstream standard version this rests on, with the
date each was last verified. A scheduled job re-checks those sources monthly and opens
an issue when any of them moves; drift is recorded in [`CHANGELOG.md`](CHANGELOG.md).

## Contributing

The crosswalk needs review more than it needs expansion. If you are an assessor, a
3PAO, or someone who has evidenced these controls for real, corrections to
`catalog/crosswalk.json` are the most useful thing you can send. Open questions are
listed in §11 of the Protocol.

## Licensing

- Code (`tools/`, `checks/`, `schema/`) — Apache-2.0, see [`LICENSE`](LICENSE)
- Specification and crosswalk (`spec/`, `catalog/`, docs) — CC BY 4.0, see [`LICENSE-SPEC`](LICENSE-SPEC)
- Name and marks — not licensed by either; see [`brand/BRAND.md`](brand/BRAND.md)
