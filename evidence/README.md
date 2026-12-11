# evidence/

Inputs some deterministic checks read from the repository under assessment. Nothing
here is published by the Foundation — these are the files **you** provide in your own
repo so a check can decide.

| File | Read by | Contents |
|---|---|---|
| `endpoints.txt` | `chk-tls-minimum-version` | One `host` per line (no scheme, no port). Lines starting `#` are ignored. |
| `dependency-scan.json` | `chk-dependency-scan` | Output of your scanner. The check requires it to be newer than 30 days. |

A check whose input is missing reports `inconclusive`, not `fail` and never `pass`.
Keeping these out of the repo is a legitimate choice — the artifact will simply show
those controls as unevidenced.
