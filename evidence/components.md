# Components and their support — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer · Reviewed every 12 months, and when a component changes (BL-SA-03)

| Component | Version in use | Security fixes until | Source |
|---|---|---|---|
| The workflows' machines | Ubuntu 26.04 LTS | about May 2031 | <https://ubuntu.com/about/release-cycle> |
| Python in the workflows | 3.12 | October 2028 | <https://devguide.python.org/versions/> |
| Python in the publish job and the watches | the one Ubuntu 26.04 carries | about May 2031, with Ubuntu | the workflow files |
| The pinned GitHub actions, analysers and OSCAL validator | as pinned | supported by their makers; Dependabot proposes each new version | the workflow files and `tools/requirements-*.txt` |
| acme.sh, which renews the certificate | installed in the hosting account | supported by its maker | DEPLOY.md "Certificate" |
| The daily traffic report, one Python script | installed in the hosting account, outside the site's folder, on 2026-12-31 | ours; it runs on the operating system's own Python 3.6, which CloudLinux maintains with the system | it only reads the web access logs, and emails counts |
| The mail server and its filters | the hosting provider's | the provider's to maintain | the hosting panel |
| The web server's operating system | CloudLinux 8, as the hosting panel shows | May 2029 | <https://cloudlinux.zendesk.com/hc/en-us/articles/5743930542620-CloudLinux-OS-life-cycle> |
| The web server | Apache 2.4, updated by the hosting provider; the newest release on 2026-12-30 | supported by its maker | the hosting panel, and <https://httpd.apache.org/> |
| The maintainer's computer and phone | Apple's newest releases, installed automatically | supported by its maker | Apple's security releases page |

**Before a date arrives:** GitHub moves the workflows to each new Ubuntu release. Python moves to a
newer version at least six months before its date. A component whose maker stops fixing it is
replaced, or the reason for keeping it and who supports it is written here.
