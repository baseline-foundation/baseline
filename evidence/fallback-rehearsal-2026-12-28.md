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

## Run 2 — passed

**Workflow:** `fallback rehearsal`, run 52408834454, on `main` at the 0.28.0 merge (`173ee0e`), 2026-12-28 about 23:35 UTC.
**Result:** **passed.** All 377 files the alternate site serves came back identical from
`https://baseline-foundation.github.io/baseline/`, hidden files included: `.well-known/baseline.json`,
`.bandit` and `.shellcheckrc`. The bundle holds 378 files. The one not compared is `.htaccess`,
which only the primary host's Apache reads; GitHub Pages ignores it by design.
That leaves two things the run cannot test. A real failover also needs the DNS change in the contingency plan, which a rehearsal deliberately leaves alone.
And the alternate site cannot apply the security headers that `.htaccess` sets.
