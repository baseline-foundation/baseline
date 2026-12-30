# Components and their support — the Baseline Foundation's system

DRAFT, not yet approved · Reviewed every 12 months, and when a component changes (BL-SA-03)

| Component | Version in use | Security fixes until | Source |
|---|---|---|---|
| The workflows' machines | Ubuntu 26.04 LTS | about May 2031 | <https://ubuntu.com/about/release-cycle> |
| Python in the workflows | 3.12 | October 2028 | <https://devguide.python.org/versions/> |
| The pinned GitHub actions and analysers | as pinned | supported by their makers; Dependabot proposes each new version | the workflow files and `tools/requirements-analysis.txt` |
| The web server and its operating system | TO CONFIRM from the hosting panel | the hosting provider's to maintain | the hosting panel |
| The maintainer's computer and phone | TO CONFIRM | Apple's current releases | Apple's security releases page |

**Before a date arrives:** GitHub moves the workflows to each new Ubuntu release. Python moves to a
newer version at least six months before its date. A component whose maker stops fixing it is
replaced, or the reason for keeping it and who supports it is written here.
