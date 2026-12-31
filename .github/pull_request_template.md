**What this changes**

**Why**

<!-- For a crosswalk change, cite the authoritative source. -->

- [ ] `bash tools/selftest.sh` passes
- [ ] If an OSCAL document changed: `python3 tools/validate_oscal.py oscal/` passes
- [ ] If a check changed: it exits 2 when it cannot run, and never passes by default
- [ ] Version strings agree (`VERSION`, `catalog/crosswalk.json`, `index.html` footer,
      `.well-known/baseline.json`) if this is a release
- [ ] `CHANGELOG.md` updated

## Effect on security and personal information

<!-- Which controls does this touch? Does it change who can do what, what is published, or what
personal information is held? Write "None" if so; do not leave it empty (evidence/change-control.md).
If it touches a component rated highest or high in evidence/risk-assessment.md, name it and say in a sentence what would
happen if this change were wrong. -->

## What to look at closely

<!-- Always name changes to workflows, tests or checks. -->
