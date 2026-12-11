# Changelog

All notable changes to the Baseline Protocol, crosswalk and reference tooling.
Dates are UTC. Upstream-version drift is recorded here even when nothing else changes.

## [0.3.0] — 2026-12-11

Crosswalk 0.2.0. AI governance, the three missing checks, and the pieces the architecture
described but did not serve.

**Added**
- **AI control family** `BL-AI-01` … `BL-AI-10`: AI and agent inventory, model/prompt change
  control, provider credentials, adversarial testing, guardrail logging, supplier
  classification, shadow-AI discovery, AI incident exercises, acceptable use, and training
  data provenance. Six are deterministic.
- **Two new frameworks in the crosswalk**: ISO/IEC 42001:2023 Annex A and the NIST AI RMF,
  alongside the existing SOC 2 common criteria that an examination applies to AI. Eight
  frameworks, 26 controls, 27 checks.
- **Checks for the three controls that had none**: `chk-authorization-enforced`,
  `chk-least-functionality`, `chk-encryption-at-rest`.
- **`tools/baseline-diff.py`** — impact diff between two artifacts: regressions, mapping
  changes, checks whose question changed, and the specific checks to re-run.
- **OSCAL plan-of-action-and-milestones** as a fourth document, derived from the same
  findings so corrective actions are never maintained separately.
- **The Registry** (`/registry/`): entry schema, `tools/registry_entry.py`, a rendered
  index, and the Foundation's own repository as the first entry — exceptions and all.
- **`tools/selftest.sh`** — eight gates, run locally and in CI: JSON, registry/crosswalk
  agreement, check-script syntax, validator against a bare repo and against itself,
  artifact schema, OSCAL structural gate, diff, and registry digests.

**Changed**
- Crosswalk 0.2.0; validator 0.4.0. The hero band now shows all eight frameworks, and the
  site carries an AI assurance section, a Registry, and twelve adoption-kit resources.
- `catalog/upstream.json` tracks fourteen sources: ISO/IEC 42001, ISO/IEC 42006, the NIST
  AI RMF, AICPA TQA 9561 and the EU AI Act join the nine security sources. The five AI
  entries carry `confidence: secondary-source` — they were verified against advisory and
  vendor reporting rather than the standards bodies, and the monthly drift job says so
  rather than implying they were confirmed at the source.
- CI runs the self-test, then the validator, then real OSCAL validation.

## [0.2.0] — 2026-12-11

The output is now a package an assessor can work from directly.

**Added**
- **OSCAL 1.2.3 export** (`--oscal-dir`): system-security-plan, assessment-plan and
  assessment-results. The check registry becomes the plan; the implementation statements
  become the SSP; the run becomes the results, with observations, findings and risks.
  Risks carry the remediation deadline, so a POA&M falls out of the same data.
- **Implementation statements**: `baseline-scope.json` now carries system characteristics,
  named accountable roles, and a statement per control of how it is implemented. Report
  §3.1 renders them and §3.2 reconciles statement against evidence, naming every control
  that has one without the other.
- Protocol §6.12–6.13 (implementation statements, machine-readable export) and two more
  conformance clauses in §9.
- `tools/validate_oscal.py`: reads all three documents through the NIST models, then
  imports them into a scratch trestle workspace and runs the full validator set. CI calls
  the same script on every push, and also fails if the published examples drift from the
  current crosswalk. A missing trestle is a skip, never a pass.
- Published example package under `examples/oscal/`.

**Validated**
- All three documents validate against compliance-trestle 5.2.2 (OSCAL 1.2.1 models) and
  pass `trestle validate -a` with no warnings, across three shapes: a fully populated
  system, a bare repository with nothing evidenced, and this repository itself.

**Fixed during validation** — found by running the real tool, not by reading the spec:
- Empty arrays were emitted for controls with no observations. Every OSCAL array is
  `minItems: 1`, so empty lists are now pruned rather than serialised, and the structural
  gate flags them.
- `import-profile` pointed at NIST's published 800-53 profile, whose own imports use
  `../..` relative hrefs that consuming tools refuse to resolve — any SSP referencing it
  failed to import. It now points at the **resolved** baseline catalog, which is
  self-contained.
- Back-matter resources that nothing referenced were replaced by direct links, removing
  the link-validator warnings.

**Changed**
- A control scoped out as not applicable is carried in OSCAL `exclude-controls` with its
  justification instead of being emitted as a finding with status `satisfied` — OSCAL has
  only satisfied/not-satisfied, and marking an untested control satisfied misstates the
  assessment. Protocol §6.13 now forbids it.
- Finding reasons use the conventional `fail` / `other` tokens, with the precise Baseline
  result carried as a property.
- Validator 0.3.0.

## [0.1.1] — 2026-12-11

Reporting rebuilt so the output is laid out the way a third-party assessor reads one.

**Added**
- Protocol §6.6–6.11: reporting in the assessor's own numbering, distinguishing the six
  reasons a control is not satisfied, the evidence index, the exceptions register,
  vocabulary mapping, and period-of-coverage honesty.
- Report §4 pivots every result onto each framework's own reference numbers.
- Exceptions register with severity, affected references, owner and remediation dates
  (30/90/180 days by severity).
- Evidence index: every item identified, timestamped and SHA-256 hashed at collection.
- `baseline-scope.json`: boundary, component inventory, and justified exclusions
  (`examples/baseline-scope.example.json`).
- Review and sign-off block, independence statement, and a limitations appendix.
- Appendix mapping Baseline results to OSCAL/SAR, SOC 2 and ISO 27001 vocabulary.
- Published example report and artifact for a fictional system under `examples/`.

**Fixed**
- Check commands resolved relative to the assessed repository rather than the Baseline
  checkout, so every deterministic check reported `inconclusive` when run against any
  repository other than Baseline's own. Commands now resolve through `$BASELINE_HOME`,
  and exit 127 is reported as inconclusive rather than silently mis-ranked.

**Changed**
- `not-evidenced` is no longer a single bucket: `no-check-defined` (tooling gap) and
  `not-applicable` (a scoping claim, requiring justification) are now distinct.
- Validator 0.2.0. Artifact schema gains `findings`, `evidence_index`, `assessor`,
  `controls[].status_detail` and `standards[].references`; existing fields unchanged.

## [0.1.0] — 2026-12-07

Initial public release of the adoption kit.

**Added**
- Baseline Protocol v0.1.0 (draft for public comment).
- Seed control crosswalk: 16 Baseline controls mapped to NIST SP 800-53 Rev. 5, NIST SP
  800-171 Rev. 3, ISO/IEC 27001:2022 Annex A, AICPA TSC (SOC 2) common criteria, and the
  HIPAA Security Rule.
- JSON Schemas for checks, artifacts and the crosswalk.
- Check registry: 13 checks (7 deterministic, 6 judgment).
- Reference validator (`tools/baseline-validate.py`), standard library only.
- Verification marks and brand rules.
- `catalog/upstream.json` pinning every upstream standard version, with verification dates.
- Monthly upstream currency check (`.github/workflows/upstream-check.yml`).

**Upstream versions pinned at release**
| Source | Version | Verified |
|---|---|---|
| NIST SP 800-53 | Rev. 5.2.0 | 2026-12-07 |
| OSCAL | 1.2.3 (2026-08-07) | 2026-12-07 |
| NIST OSCAL content | 1.6.0 (2026-10-22) | 2026-12-07 |
| NIST SP 800-171 | Rev. 3 | 2026-12-07 |
| Secure Controls Framework | 2026.3 | 2026-12-07 |
| FedRAMP | 2026 Consolidated Rules (Rev5 / 20x) | 2026-12-07 |
| ISO/IEC 27001 | 2022 (incl. Amd 1:2024) | 2026-12-07 |
| AICPA TSC | 2017 (2022 points of focus) | 2026-12-07 |
| HIPAA Security Rule | 2013 Omnibus; update still proposed | 2026-12-07 |

**Known limitations**
- The crosswalk is `seed`: informative, not assessment-grade. Every mapping needs review
  against the authoritative sources before it is relied on.
- `BL-AC-02`, `BL-CM-03` and `BL-SC-02` have no checks yet and will report `not-evidenced`.
