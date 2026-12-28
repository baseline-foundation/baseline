# Remediation templates

Starting documents for the judgment checks that most systems answer with a written plan or record.
`tools/baseline_next.py` names the template for each check it suggests.

**How to use one.** Copy it into your own repository (the Foundation keeps its copies in
`evidence/`), replace every `<placeholder>`, delete what does not apply to your system, and say why
in its place. Then the accountable person reads the final text, approves it, and only then answers
the check. An AI assistant may draft or fill a template; it may not approve the document or answer
the check (Protocol section 3.9). A template answers nothing by itself: a check is met by what your
system actually does, as the approved document records it.

The Foundation's own filled-in versions, for a one-person project with a static site, are in
`evidence/` in this repository, as worked examples.

| Template | Checks it helps answer |
|---|---|
| `contingency-plan.md` | chk-continuity-plan, chk-continuity-plan-depth |
| `supply-chain-plan.md` | chk-supply-chain-risk, chk-acquisition-and-scrm |
| `retention-schedule.md` | chk-records-retention, chk-information-deleted |
| `configuration-plan.md` | chk-configuration-plan, chk-baseline-configuration-maintained |
| `authorization-to-operate.md` | chk-authorization-to-operate |
| `legal-requirements.md` | chk-legal-requirements |
| `training-records.md` | chk-security-training, chk-awareness-insider-social |
| `maintenance.md` | chk-maintenance-controlled, chk-maintenance-tools-inspected |
| `security-architecture.md` | chk-secure-development-lifecycle, chk-security-architecture |
| `audit-records.md` | chk-audit-record-generation, chk-audit-additional-content |
| `incident-reporting.md` | chk-incident-reporting, chk-incident-reporting-support |
| `external-connections.md` | chk-external-connections |
| `personnel-security.md` | chk-personnel-security |
