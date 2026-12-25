# evidence/

Inputs some deterministic checks read from the repository under assessment — the files
**you** provide in your own repo so a check can decide.

This repository is also a subject: it is assessed by CI on every push, so the
Foundation's own `endpoints.txt` is committed here rather than ignored. An input that
exists only on a maintainer's machine produces a record nobody else can reproduce.

| File | Read by | Contents |
|---|---|---|
| `endpoints.txt` | `chk-tls-minimum-version` | One `host` per line (no scheme, no port). Lines starting `#` are ignored. |
| `dependency-scan.json` | `chk-dependency-scan` | Output of your dependency scanner, as JSON. At most 30 days old. |
| `code-analysis.sarif.json` | `chk-code-analysis` | Your code analyser's latest results as a SARIF 2.1.0 log (Semgrep `--sarif`, CodeQL, `bandit -f sarif`, `gosec -fmt sarif`, …). At most 30 days old, dated by the run's end time. Every suppressed result needs a `justification`. |
| `control-heartbeats.json` | `chk-control-heartbeats` | Each automated control's `name`, `interval_hours` (or `interval_days`) and `last_success`, plus a top-level `generated_at`. At most 7 days old. Best written by the jobs themselves. |
| `policy-index.json` | `chk-policy-coverage` | For each of the 18 control families in SP 800-53's moderate baseline, the committed `documents` that are its policy and procedures with `approved_on` and `approved_by` (a human, in a role from the scope file when it lists any), or a `not_applicable` reason. `reviewed_at` at most 366 days old; approvals at most `review_months` (default 12) old. |
| `security-settings.json` | the 22 settings checks (`chk-log-protection`, `chk-remote-access`, … each control's own) and `chk-security-settings-attested` | How each security setting in `catalog/settings.json` is set, with the weakest value where it is set in several places. Every setting names where it is set, `checked_on`, `checked_by` (a human, by a role the scope file declares) and evidence (a committed file, such as a Terraform file, can be the evidence), and rests on the attestation, which binds the record's SHA-256 (Protocol §3.11). The record itself must be committed. `reviewed_at` at most 366 days old. |
| `security-events.json` | `chk-security-event-register` | The register of security events: `reviewed_at`, `closers` (the roles allowed to assess and close an event), `independent_closer`, and each event's assessment and closure, decided by a human (Protocol §3.9). `reviewed_at` at most 31 days old. An empty `events` list is a statement that none occurred. |

**How old is too old.** A check that rests on one of these files declares its limit
(Protocol §3.7). The validator never uses the file's modification time, which a clone
resets. It reads a date inside the file — first any place the check names, then the first
it finds of `generated_at`, `generated`, `created_at`, Trivy's `CreatedAt`, `date`,
`timestamp`, `scanned_at` or Grype's `descriptor.timestamp`; in a SARIF log, the oldest
run's `endTimeUtc` or `startTimeUtc`, if every run records one — and the file's last commit:

- committed and unchanged: the **earliest** of the date inside it and the last commit's
  author and committer dates;
- uncommitted, or in a **shallow clone** (`git clone --depth 1`, the CI default), whose one
  commit says nothing about when the file changed: only the date inside it counts.

A pass resting on evidence that is too old, dated after today, or cannot be dated is
`inconclusive`, and an attestation does not stand in for it. Put a date inside the file
(for SARIF, keep the analyser's invocation times; most tools can write them) or check out
with full history (`fetch-depth: 0`).

**When a file is missing.** `endpoints.txt` is an input: without it the TLS check cannot
run and reports `inconclusive`. The others are the evidence their control asks for:
when the file is absent the check reports `fail` (for the dependency scan, only when a
lockfile shows there are components to scan). A control that does not apply to your
system is scoped out once, with a reason, in `baseline-scope.json`. Neither is ever `pass`.

**Scrub before committing.** The secret checks do not search `evidence/`, because
evidence may legitimately quote what a scanner matched. Remove credentials, user data and
environment variables from exports before they go here.

Example `control-heartbeats.json`:

```json
{
  "generated_at": "2026-12-20T07:30:00Z",
  "jobs": [
    {"name": "dependency scan", "interval_hours": 24, "last_success": "2026-12-20T05:43:00Z"},
    {"name": "offsite backup",  "interval_days": 7,   "last_success": "2026-12-16T02:00:00Z"}
  ]
}
```

Example `security-events.json`, from a one-person organization whose AI agent caused an
event. The agent drafted the assessment; the human made it and closed the event:

```json
{
  "reviewed_at": "2026-12-24T15:00:00Z",
  "closers": ["Maintainer"],
  "independent_closer": false,
  "events": [
    {
      "id": "EV-2026-001",
      "detected_at": "2026-12-20T14:02:00Z",
      "summary": "The agent committed a debug log line that printed a session token to CI output.",
      "caused_by": "ai-agent",
      "assessment": {
        "assessed_at": "2026-12-20T15:10:00Z",
        "assessed_by": {"kind": "human", "role": "Maintainer"},
        "drafted_by": {"kind": "ai-agent", "name": "coding agent"},
        "severity": "moderate",
        "incident": true,
        "reason": "A live credential was exposed in logs readable by every collaborator."
      },
      "status": "closed",
      "closure": {
        "closed_at": "2026-12-21T09:30:00Z",
        "closed_by": {"kind": "human", "role": "Maintainer"},
        "actions": "Token revoked and reissued; log line removed; CI logs for the affected runs deleted.",
        "evidence": ["https://github.com/acme/api/pull/412", "https://github.com/acme/api/actions/runs/123456"],
        "verified": "The revoked token is refused by the API; the re-run log shows no token.",
        "independent": false,
        "independence_note": "Sole accountable person; no independent closer available."
      }
    }
  ]
}
```

Example `policy-index.json`. One document may cover several families; a family that does not
apply says why:

```json
{
  "reviewed_at": "2026-12-24T15:00:00Z",
  "review_months": 12,
  "families": {
    "AC": {"documents": ["policies/access.md"], "approved_on": "2026-11-02",
           "approved_by": {"kind": "human", "role": "security-lead"}},
    "IR": {"documents": ["SECURITY.md", "policies/incident.md"], "approved_on": "2026-11-02",
           "approved_by": {"kind": "human", "role": "security-lead"}},
    "PE": {"not_applicable": "No premises: everything runs on a cloud provider whose SOC 2 report covers physical security."}
  }
}
```

(A real index lists all 18 families: AC AT AU CA CM CP IA IR MA MP PE PL PS RA SA SC SI SR.)

Example `security-settings.json`. Every setting names where it is set (a console, an identity
provider or a committed file), who checked it and when, and evidence, which may be a committed
file. A setting that only some systems need may say why it does not apply, and a log group that
holds no security logs is listed as `file#address` with the reason:

```json
{
  "reviewed_at": "2026-12-25T12:00:00Z",
  "settings": {
    "logs.retention_days": {"value": 400, "where": "Terraform, infra/logging.tf",
                            "checked_on": "2026-12-20",
                            "checked_by": {"kind": "human", "role": "security-lead"},
                            "evidence": ["infra/logging.tf"]},
    "auth.lockout_attempts": {"value": 5, "where": "Okta sign-on policy",
                              "checked_on": "2026-12-20",
                              "checked_by": {"kind": "human", "role": "security-lead"},
                              "evidence": ["evidence/okta-sign-on-policy.pdf"]},
    "ids.single_factor_password_min_length": {"value": 0, "where": "Okta",
                                "checked_on": "2026-12-20",
                                "checked_by": {"kind": "human", "role": "security-lead"},
                                "evidence": ["evidence/okta-sign-on-policy.pdf"],
                                "note": "Every password is paired with a second factor."}
  },
  "log_groups_without_security_logs": {
    "infra/logging.tf#aws_cloudwatch_log_group.lambda_debug": "Lambda debug output only; security events go to the audit group."
  },
  "not_applicable": {
    "remote.working_rules": "Everyone works on the organization's premises; nobody works from anywhere else."
  }
}
```

(A real record covers every setting the checks need; each check names the ones it is missing.)
