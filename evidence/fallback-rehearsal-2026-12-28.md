# Fallback rehearsal — 2026-12-28

**Control:** BL-CP-02 (the contingency plan's alternate site, GitHub Pages)
**Workflow:** `fallback rehearsal`, run 52391950305, on `main` at the 0.27.0 merge
**Result:** **not passed.** 371 of the bundle's 374 files were served identically from
`https://baseline-foundation.github.io/baseline/`. Three were not served at all:
`.well-known/baseline.json`, `.bandit` and `.shellcheckrc`.

## What it showed

`actions/upload-pages-artifact` leaves hidden files out of what it publishes. On a real failover,
the alternate site would therefore have lost `/.well-known/baseline.json`, the machine-readable
index that adopters' tools read first. No DNS was touched, and the live site was unaffected.

## Acted on

0.28.0 packs the bundle in the workflow itself, hidden files included, in the form `deploy-pages`
reads. The rehearsal is run again once that is on `main`, and its result is recorded here. Until a
run passes, chk-continuity-plan-depth stays answered no.
