# Information flows and connections — the Baseline Foundation's system

Approved 2026-12-31 by the Maintainer · Reviewed every 12 months, and when a connection is added or removed (BL-AC-03)

## What anyone can do without signing in

| Without signing in | Why |
|---|---|
| Read the website and its files | they are published to be read |
| Read and copy the public repository, its runs, issues and releases | the work is open |
| Send email to the published addresses | so people can ask questions and report problems |

Nothing else. Opening an issue, proposing a change or reporting privately needs a GitHub account.
Changing anything needs an account the maintainer approved. The site has no forms that write.

## Connections inside the system

Each is authorized by the maintainer. It ends when the need for it ends, and at once if either
side is compromised.

| Connection | Interface | What it carries | How it is protected |
|---|---|---|---|
| Repository to the workflows | GitHub's own | the public code, and a short-lived token | read-only unless a job needs more; actions pinned by hash |
| The validate job to the publish job | GitHub job output | the bundle's digest | the publish job rebuilds the bundle and refuses if the digest differs |
| The publish job to the hosting account | FTPS | the built site | a login limited to the site's folder, held as a secret of the `production` environment |
| The daily host file check to the hosting account | FTPS | a list of the site's files, and `.htaccess` | the same login, which could write; the job sends no command that does, and runs only this repository's scripts and Ubuntu's `lftp` |
| The scheduled checks to GitHub issues | GitHub's API | what a check found | the workflow's own token, limited to what the job needs |

## Connections out

| From | To | Why |
|---|---|---|
| The workflows | PyPI, Ubuntu's archive and NIST's published files | to install tools (packages from PyPI pinned by hash, Ubuntu's signed by Ubuntu) and check the OSCAL output |
| The workflows | CISA, the standards bodies' pages, and the live site | the advisory watch, the monthly standards check, the live site check |
| The hosting account | Let's Encrypt | to renew the certificate |
| The hosting account | the maintainer's mailbox | once a day, how many visits the site had and where they came from: counts, never a visitor's address |

None of them carries anything private. Connections from outside are in DEPLOY.md "External connections".

## What enforces it

GitHub's permissions and environment rules decide what the workflows can reach. The deploy publishes
only what the bundle script packs, after a scan for credentials and private words. The site's
Content Security Policy lets a page load and send only to the site itself.
