# Crosswalk 0.4.0 — how BL-IR-02 was mapped

Researched 2026-12-24 against the published standards. The crosswalk is still `seed`: an
accredited assessor should review these before anyone relies on them.

## Why a new control

BL-IR-01 asks that an incident process exists and has been exercised. BL-AU-02 asks that
logs are reviewed on time. BL-SI-01 gives findings a deadline. None of them requires each
security event to be assessed and then closed on evidence, so an organization could meet
all three while real events sat open, or were closed with nothing behind the closure. An
adopter reported the gap, together with a question the earlier controls did not answer:
who closes an event an AI agent caused, when the organization has one human? BL-IR-02 and
Protocol §3.9 answer both.

## BL-IR-02 — Security events are assessed and closed only with evidence

| Framework | Mapping | Why |
|---|---|---|
| NIST SP 800-53 r5 | IR-4, IR-5 | Incident handling (analysis, containment, recovery); incident monitoring, which is tracking and documenting incidents. |
| NIST SP 800-171 r3 | 03.06.01, 03.06.02 | Incident handling; incident monitoring, reporting and response assistance, which begins "track and document". |
| ISO/IEC 27001:2022 | A.5.25, A.5.26 | Assessment of and decision on information security events; response to information security incidents. A.5.25 is the triage this control records. |
| SOC 2 TSC (2017) | CC7.3, CC7.4 | Security events are evaluated to decide whether they are incidents; incidents are responded to. |
| HIPAA Security Rule | 164.308(a)(6)(ii) | Response and reporting: identify and respond to incidents, mitigate them, and document them and their outcomes. |
| NIST AI RMF 1.0 | MANAGE 4.3 | Incidents and errors are communicated to relevant AI actors, and processes for tracking, responding to and recovering from them are followed and documented. Mapped for the second half: events an AI agent causes are tracked, assessed and closed here. Communicating them is not checked. |

Considered and not used, after review:
- **ISO/IEC 42001 A.8.4** (communication of incidents): only a plan for telling an AI
  system's users about incidents, with no tracking or closure part to map to.
- **ISO/IEC 27001 A.5.27** (learning from incidents): arguable, but the register records
  closure, not lessons; BL-IR-01's exercise check asks for lessons.
- **IR-6 / CC7.5** (reporting to authorities; recovery): the control records the decision
  and the closure, not who was told or how service was restored.
- **AU-6** (audit record review): already on BL-AU-02. That control is the review routine;
  this one is what happens to each event the routine finds.

## Who may assess and close (Protocol §3.9)

An AI agent may draft an assessment or a closure, gather its evidence, and be reviewed
by a separate agent. It is never recorded as having assessed or closed an event, including
one it caused. A human in an accountable role decides. Where nobody independent of the
work can close an event, as in a one-person organization, the closure says so. The record
states the limit instead of implying a separation that does not exist.
