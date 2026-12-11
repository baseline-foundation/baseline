**What this changes**

**Why**

<!-- For a crosswalk change, cite the authoritative source. -->

- [ ] `bash tools/selftest.sh` passes
- [ ] If an OSCAL document changed: `python3 tools/validate_oscal.py oscal/` passes
- [ ] If a check changed: it exits 2 when it cannot run, and never passes by default
- [ ] Version strings agree (`VERSION`, `catalog/crosswalk.json`, `index.html` footer,
      `.well-known/baseline.json`) if this is a release
- [ ] `CHANGELOG.md` updated
