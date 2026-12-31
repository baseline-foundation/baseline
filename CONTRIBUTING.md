# Contributing

The crosswalk needs review more than it needs expansion.

## The most valuable contribution

A correction to `catalog/crosswalk.json` from someone who has evidenced these controls for
real — an assessor, a 3PAO, an auditor, or an engineer who has been through the
examination. The crosswalk ships marked `seed` precisely because it has not had that
review. Telling us a mapping is wrong is worth more than adding ten new ones.

Include the authoritative source for your correction. Where this crosswalk and the Secure
Controls Framework disagree, the SCF governs.

## Adding a check

1. Write `checks/chk-<name>.json` against `schema/check.schema.json`.
2. Add the check id to the controls it evidences in `catalog/crosswalk.json`.
3. Put the script in `tools/checks/`, referenced as `"$BASELINE_HOME/tools/checks/<name>.sh"`.
4. Exit codes: `0` pass, `1` fail, `2` inconclusive, `3` not applicable. **A check that
   cannot run must exit 2.** Never pass by default — that is the one rule with no
   exceptions.
5. Run `bash tools/selftest.sh` before opening the pull request.

Checks worth contributing are the ones true for everyone, not the ones specific to your
stack. A check that only works against one framework or one cloud belongs in your own
registry.

## Teaching discovery something new

Discovery is data, not code: add a detector to a fact in `catalog/discovery.json` (a path
pattern, a package name, a regular expression over named files, a git author pattern, or a
scope-file field), or a new fact with the question a person would answer when nothing is
found. A weak signal goes under `hints`, not `detect`: it is shown beside the question and
decides nothing. Then say which requirements the fact brings in, in `catalog/applicability.json`, with a
`why` for when it does not hold. Add a case to `tools/selftest_discovery.py` that the
detector finds what it is for and nothing else, and run `python3 tools/applicability.py --check`.
A detector must never record the text it matched, only where.

## Writing a check that runs against untrusted code

Your script runs with someone else's repository as the working directory. Read, don't
write. Invoke Python as `python3 -I` so the assessed repository cannot inject modules.
Don't execute anything you found in the target.

## Changes to the Protocol

Open an issue first. Section 11 lists the questions already known to be open; a change
that alters what conforming implementations must do increments the minor version.

## Changes to the parts everything rests on

`evidence/risk-assessment.md` rates each component. If your change touches one rated highest or high (the checks and the
validator, who may change `main`, the deploy), name it in the pull request and say in a sentence what would happen if the
change were wrong. This applies to AI agents too.

## Tone of the documentation

Say what is true, including when it is unflattering. The Foundation's own Registry entry
shows its open exceptions, and the controls it has not been able to test, because that is
the honest result.
Documentation that oversells the tooling is a defect.
