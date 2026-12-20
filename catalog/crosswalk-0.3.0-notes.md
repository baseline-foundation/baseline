# Crosswalk 0.3.0 — how the two new controls were mapped

Researched 2026-12-20 against the published standards. The crosswalk is still `seed`: an
accredited assessor should review these before anyone relies on them.

**One rule for HIPAA.** The Security Rule has no requirement written for analysing custom
code or for proving automated jobs still run. This crosswalk already places technical
evaluation activities (configuration baselines, change review) under 164.308(a)(8),
Evaluation; the two new controls follow the same rule rather than being left unmapped.

## BL-SA-01 — First-party code is analysed for security flaws

| Framework | Mapping | Why |
|---|---|---|
| NIST SP 800-53 r5 | SA-11, SA-11(1) | Developer testing and evaluation, which names static, dynamic and binary analysis of custom software; SA-11(1) is static code analysis. |
| NIST SP 800-171 r3 | none | The r3 tailoring tables (Appendix C) mark SA-11 and SA-15 NCO, not directly related to protecting CUI: no r3 requirement exists. |
| ISO/IEC 27001:2022 | A.8.28, A.8.29 | Secure coding; security testing in development and acceptance. |
| SOC 2 TSC (2017) | CC8.1 | Changes are designed, developed and tested before implementation. |
| HIPAA Security Rule | 164.308(a)(8) | Technical evaluation (see the rule above). |

Considered and not used: SA-15 (development process in general, already on BL-IA-02).

## BL-CA-01 — Automated security controls show they are still running

| Framework | Mapping | Why |
|---|---|---|
| NIST SP 800-53 r5 | CA-7 | Continuous monitoring: ongoing evidence that controls remain in place. |
| NIST SP 800-171 r3 | 03.12.03 | Continuous monitoring (CA-7 in the r3 tailoring tables). |
| SOC 2 TSC (2017) | CC4.1 | Ongoing or separate evaluations of whether controls are present and functioning. |
| HIPAA Security Rule | 164.308(a)(8) | Technical evaluation (see the rule above). |

Considered and not used, after review:
- **SI-6** (security function verification): the check shows jobs ran, not that they
  worked correctly.
- **AU-5 / 03.03.04** (response to audit-logging failures): the check does not require a
  logging job, so it cannot stand for that requirement.
- **SI-4 / ISO A.8.16** (monitoring for anomalous behaviour): about watching the system,
  not about proving the watchers run.

## Also in 0.3.0

BL-IA-02 lists `chk-ai-keys-not-in-source`, which already declared that control.
