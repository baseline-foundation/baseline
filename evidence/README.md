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
run and reports `inconclusive`. The other three are the evidence their control asks for:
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
