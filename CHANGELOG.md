# Changelog

All notable changes to the Baseline Protocol, crosswalk and reference tooling.
Dates are UTC. Upstream-version drift is recorded here even when nothing else changes.

## [0.38.0] — 2026-12-31

**The Foundation's first practice incident, and what it changed.** Validator 0.23.0, Protocol 0.6.0 and crosswalk 0.12.0 are unchanged. Nothing changes for adopters.

- **The practice** (`evidence/incident-exercise-2026-12-31.md`): a changed link on the home page, a stolen login, and visitors to tell. It found that the plan did not say which system it was for, that the order of steps was unclear, and that the daily site check has two blind spots.
- **Every file on the host is compared with what we published**, once a day (`tools/host_files.py`, `host-files.yml`). The live site check asks for the files we published, so it could not see one that someone added, or read `.htaccess`. It takes the list twice, lftp's and the server's own for each folder, because a line break in a name can hide a file in the first. The job uses the deploy's login, because the host offers no read-only one; it sends no command that writes.
- **Visits are counted from the host's own logs**, once a day, for the maintainer. The site has no analytics script and sets no cookies. The access logs are now kept for a year (`evidence/retention-schedule.md`), which an incident would need too.
- **The main pages are compared every hour** (`hourly-pages.yml`), instead of only once a day.
- **Four documents, approved by the maintainer:** a risk assessment, roles with a yearly review, rules for people who work on the system, and an incident plan. SECURITY.md now says visitors who may have been harmed are told within 24 hours.
- **The Foundation's own record:** 40 of 74 controls pass, up from 36, and 285 of 551 requirements are met, up from 244. BL-RA-02, BL-GV-01, BL-PS-01 and BL-IR-01 are new. BL-SC-04 is partly met.
- **The advisory watch** is one of the controls the heartbeat watch checks. Four weaknesses in `orjson`, which `compliance-trestle` needs, are recorded as open: no fix has been released.

## [0.37.0] — 2026-12-31

**Baseline can read AWS's own settings, and write a security overview for each client you host.** Validator 0.23.0, Protocol 0.6.0 and crosswalk 0.12.0 are unchanged.

- **`tools/collect_aws.py`** reads an AWS account and writes what it found as counts, with no names. It can only send read requests, stops if it is signed in to the wrong account, and says what it could not see. The names of the weak points go in a separate private file. It has been tested against a made-up account and AWS's published definitions, not yet against a real account.
- **A setting AWS contradicts now fails.** Where a system commits `evidence/aws-readings.json`, the checks for BL-AU-03, BL-SC-03, BL-IA-03 and BL-IA-04 compare it with the settings record. Agreement never passes a setting: a person still answers for it. A system with no such file sees no change.
- **`tools/client_overview.py`** writes one page for each client, from the record of the platform they share and the record of each client's own part. It says what is in place and how much is not yet, by area; the AI used for that client; and what stays with the client. It names no other client, says DRAFT until a person approves it, and refuses a record over 100 days old. See ADOPTING.md.
- **A stricter Content Security Policy.** The site's style blocks are now named one by one, as its scripts were. Only style attributes stay open, and `tools/csp.py` says why.
- **The advisory watch remembers.** Its first run found five weaknesses being used in attacks in products the Foundation uses. All five were already fixed here. The watch now reads `evidence/advisories.md` and stops raising one when every row that names it says DONE.
- **Fewer update requests that can't work.** `compliance-trestle` needs 19 of its packages at one exact version, so Dependabot no longer proposes raising one alone. Its alerts for known weaknesses stay on.

## [0.36.0] — 2026-12-30

**A passing control now shows its evidence.** Validator 0.23.0. Protocol 0.6.0 and crosswalk 0.12.0 are unchanged.

- **The dashboard** shows what a passing control rests on: what each script found, each answer a person gave and the limits stated with it, and every piece of evidence cited, with how long it counts and whether it is published or held privately. For that, the record now carries an answer's `scope_note`. **If you publish your record, read your scope notes first:** they were not in it before. Before, only a control that did not pass could be opened for detail.
- **An account watch** (`tools/account_watch.py`), run daily by the heartbeat watch. It opens an issue if an account nobody approved has changed the repository, if `main` changed in any way but the maintainer merging a pull request, or if an account has gone 90 days unused. It sees only accounts that act: one that was given access and never used is found by the yearly access review.
- **An advisory watch** (`tools/advisory_watch.py`), run weekly. It reads CISA's catalog of weaknesses being used in attacks and opens an issue when one touches the Foundation's components. If the catalog cannot be read, that is a failure, not a pass.
- **Eleven more of the Foundation's controls pass:** BL-AC-02, BL-SI-01 and BL-SR-02, and the first eight of the 22 settings controls (BL-AC-03, BL-SA-03, BL-SA-04, BL-SC-07, BL-SC-08, BL-SI-03, BL-SI-04 and BL-SI-05). New documents, approved by the maintainer: who holds each privilege, where security advisories come from, connections, components and their support dates, and email filtering. The first settings record is `evidence/security-settings.json`. The other 14 settings controls now read "partial" instead of "exception", because the shared question about the record is answered; their own checks still fail, and they do not pass.
- **The OSCAL validator is pinned by hash,** with everything it needs (`tools/requirements-oscal.txt`). Until now CI installed its newest release on every run.
- **Corrected:** the device rules called the maintainer's computer the maintainer's own. The maintainer's employer supplies it. The device rules, supply-chain plan, retention schedule and remote working rules now say so or allow for it, and two answers are restated.
- **Corrected:** `chk-authorization-enforced` said there were no outside collaborators. The build agent's account has been one since 2026-12-30.

## [0.35.0] — 2026-12-30

**Who builds and who approves are now two different accounts, and GitHub enforces it.** Validator 0.22.0, Protocol 0.6.0 and crosswalk 0.12.0 are unchanged.

- **The build agent works from its own GitHub account.** It opened a pull request and tried to merge it with every check passed, and GitHub refused (`evidence/merge-refusal-test-2026-12-30.md`). A change to `main` now needs the maintainer's approval, which GitHub cancels if anything is added.
- **BL-CM-02, BL-AC-04 and BL-IA-01 pass.** New documents, approved by the maintainer: `evidence/change-control.md` and `evidence/duties-separated.md`. The second also says what is not split: one person owns both accounts, so the split cannot stop that person acting alone.
- **AI-USE.md 1.4** says so in place of "a practice, not something GitHub enforces". The access review and three answers that cited 1.3 are renewed. Each replaced answer is kept under `attestations/superseded/`.
- **Two-factor sign-in is required** for everyone in the Foundation's GitHub organization, by secure methods only. This closes the Foundation's oldest high-severity finding, and BL-IA-01 passes.
- **Access is removed the same day** when someone leaves; the policy had set no time.
- **The pull request template** asks for a change's effect on security and personal information.
- **`tools/evidence_add.py` no longer assumes a person.** It wrote that a person had added a piece of evidence whoever ran it. `--added-by human` or `--added-by agent --by NAME` is now required. An adopter reported this. Check the `added_by` of anything an agent added with 0.32.0 to 0.34.0.
- **An auditor output could refuse a sound record.** A failed test on a control the system had scoped out counted against a requirement that its other controls satisfy, so the SOC 2, HIPAA or NIST output stopped with an error. It no longer counts. The dashboard was leaving the NIST SP 800-53 report out of the Foundation's own record for this reason.
- **`chk-data-provenance-recorded`** read a staff training log (`training-records.md`) as a model's training data. It no longer does, and a failure now names the files it read. The same name as a data file, or in a data folder, still counts.

## [0.34.0] — 2026-12-30

**The Foundation's emergency instructions now match what was rehearsed, and its record says what is true today.** Validator 0.22.0, Protocol 0.6.0 and crosswalk 0.12.0 are unchanged.

- **The backup site.** DEPLOY.md told a reader to publish GitHub Pages from a branch. That is not what was rehearsed on 2026-12-28, and it would have published files the site leaves out. It now gives the rehearsed method step by step: the mail records to check first, the DNS changes, the certificate wait, and how to switch back. The DNS change has still not been carried out for real. A reader who had never seen Baseline found this by following the instructions.
- **Restore and certificate.** DEPLOY.md says how to check a real restore onto the live address, which the restore check refuses, and what to look at when certificate renewal fails.
- **The private-words check** (BL-AC-08) moves from pull requests to the publish job. Its secret now belongs in the `production` environment, which only `main` can use. As a repository secret, any account able to push a branch could have read it. A word found, or a search that could not run, stops the publish. The self-test runs the new gate, and three new mutations prove it notices when the gate is broken.
- **What a passing check is worth.** DEPLOY.md says the results on a pull request are advice: an account that can push branches can make a commit carry a check of its own making. The approval is the maintainer's merge, after which everything is tested again from `main` before publishing.
- **Four implementation statements corrected**, in wording the maintainer approved: BL-CA-01, BL-SI-01, BL-CP-02 and BL-SC-06. Three said something was missing that is now in place, and one named the wrong party as renewing the certificate. No control's result changes because of them.
- The contingency plan records the 2026-12-28 backup site rehearsal, which it still said had not happened.

## [0.33.0] — 2026-12-29

**The site shows what a run gives you beyond the record.** Validator 0.22.0, Protocol 0.6.0 and crosswalk 0.12.0 are unchanged.

- **"What you get"** on the home page has three new lines, in wording the maintainer approved:
  - the dashboard, with a link to the example;
  - what to work on next;
  - evidence tied to the answer.

  Below them is a picture of the example dashboard for the fictional system. It shows a control that does not pass, opened to show why and what would fix it. The picture has light and dark versions and is served from the site itself.
- **"Scale and scope"** gains an Evidence row. **"Where Baseline stands"** says the evidence locker reads GitHub's settings, and that collectors for other providers are still to come.
- Checked in light and dark mode and at phone width.

## [0.32.0] — 2026-12-29

**The evidence locker: an answer tied to the exact evidence it rests on.** Protocol 0.6.0 (new §3.12 and conformance item 21), validator 0.22.0; crosswalk 0.12.0 is unchanged.

- **`tools/evidence_add.py`** puts a screenshot, an export, a document or a record in `evidence/artifacts/`. It lists the piece in `evidence/artifacts/manifest.json` with:
  - what it shows and the checks it supports;
  - its kind, who added it and when;
  - when it stops counting, and the SHA-256 of its bytes.

  Before writing, the tool:
  - removes hidden metadata from PNG and JPEG pictures: text chunks, EXIF, XMP and comments, which can hold where and on what device a picture was taken;
  - refuses other pictures, files over 10 MB and unknown kinds;
  - refuses text that holds a credential, naming the line and kind, never the value.

  `--private "where it is kept"` copies nothing: it records only the hash and where the evidence is held, for evidence that should not sit in the repository.
- **Answers tied to their evidence (Protocol §3.12).** An attestation cites a piece as `{"artifact": "EV-001"}`.
  - A yes counts only while every piece it cites is in the manifest, unchanged and unexpired. Otherwise it is recorded as inconclusive, with the reason. A no stays a no.
  - A piece held privately counts, and the record says so and gives its hash.
  - The report has a new section, 6a, listing every cited piece and its state.
- **`tools/collect_github.py`**, the first collector. It reads from GitHub's API a repository's branch protection, rulesets, secret scanning and push protection, Dependabot alerts and security updates, and the organization's two-factor requirement.
  - It keeps only those settings, with each request, its status and a hash of each answer, and adds them to the locker as an export, added by a tool.
  - A setting the token cannot see is written as "not visible to this token", never guessed.
  - It only reads, and never writes the token.
- **Dashboard:** each open judgment check shows the evidence its answer cites, with each piece's state. Where none is cited, it shows the command to add some.
- **ADOPTING §4b** explains the locker and recommends exports over screenshots where a collector exists.
- **Self-test gate 31** (step 31): 26 cases covering metadata removal, every refusal, each state of a cited piece, and the collector's output. Four mutations, all caught.
- **Protocol 0.6.0** is a minor version: conforming implementations must now apply §3.12.

## [0.31.0] — 2026-12-29

**The dashboard says why a control does not pass, and how to fix it.** Validator 0.21.0, Protocol 0.5.2 and crosswalk 0.12.0 are unchanged.

- **Why and how, in the control's list.** In `tools/baseline_dashboard.py`, a control that does not pass now opens with each of its open checks. For each one it gives:
  - **why it is open**, in the record's own words: what an automatic check printed, or that a person answered no (and when), or that nobody has answered yet;
  - **what would close it**;
  - **the question the check asks, and the evidence that would satisfy it**;
  - **the remediation template to start from**, where there is one.

  The list also gives the control's open findings with their due dates, and about how many more requirements passing it would meet. All of it comes from the record and from `tools/baseline_next.py`: nothing is written by a model.
- **Self-test step 30** now checks that every control that does not pass explains each of its open checks, and that no passing control carries such a list.
- Checked in light and dark mode and at phone width, where the list now wraps to the screen.

## [0.30.0] — 2026-12-29

**The dashboard carries each standard's auditor report.** Validator 0.21.0, Protocol 0.5.2 and crosswalk 0.12.0 are unchanged.

- **Reports for auditors, in the page.** `tools/baseline_dashboard.py` now writes into the page the report an auditor of each standard that applies expects: the ISO 27001 and ISO 42001 statements of applicability, the ISO 9001 evidence map, the SOC 2 controls matrix, the HIPAA safeguard matrix, the SP 800-53 and SP 800-171 SSP and POA&M, and the NIST AI RMF profile. Pick a standard and a format (HTML or Markdown), then view it in the page or save it as a file.
  - Each report is written by `tools/auditor_outputs.py` from the same record, in the same run, so it cannot disagree with the page.
  - The page still loads nothing and links nowhere. A report's links become their words, and a saved HTML report is one file with its own styles.
  - A standard that does not apply gets no report, and the page names it. A report that cannot be built is named with the reason, and the others are still included.
  - New options: `--target` and `--management-register`, as for the validator, so the ISO clause results are judged from the register. `--no-reports` leaves the reports out.
  - With the reports, the page holds what they hold (implementation statements, evidence ids, owners, register locations). ADOPTING.md now says to keep it like the record.
- **Self-test step 30** now checks three things: each report in the example page is byte-for-byte what the validator wrote from the same record; the reports load, run and link nothing; and the standard that does not apply is named.
- Checked in light and dark mode and at phone width. Viewing and saving work, and no network request is made.

## [0.29.0] — 2026-12-29

**The dashboard shows the requirements behind each control.** Validator 0.21.0, Protocol 0.5.2 and crosswalk 0.12.0 are unchanged.

- **Select a control, see every requirement it serves.** In `tools/baseline_dashboard.py`, each control in the control-by-control table now opens a list of every requirement it serves, grouped by standard (SP 800-53, SP 800-171, ISO 27001, SOC 2, HIPAA, ISO 42001, NIST AI RMF). Each line gives the requirement's id and title, and where that requirement stands across every control behind it: met, waiting on an answer, failing, could not decide, or not tested here. Select the control again to close the list. The status filter closes the lists of the controls it hides. The page is still one file that loads nothing from anywhere. Self-test step 30 now checks that each control's list holds exactly the requirements its count says.
- **The Foundation's own record.** On the maintainer's approval:
  - The TLS check is recorded as a test performed elsewhere, from the live site check's GitHub run, which found TLS 1.0 and 1.1 refused.
  - The remediation-deadlines check is answered yes. No deadline has come due yet, so it expires on 2027-02-01.
  - The continuity-plan check is answered yes after a second fallback rehearsal served all 377 files from the alternate site.

## [0.28.0] — 2026-12-28

**People who work on the system, and people who use the product, are asked about separately.** Crosswalk 0.12.0. Validator 0.21.0 and Protocol 0.5.2 are unchanged. This change comes from an adopter's note.

- **BL-PS-01 now has two questions.** `chk-access-agreements` asked whether "everyone with access to the system" had signed a confidentiality or access agreement. For a product with customers, that included every customer, so the honest answer was always no. It now asks about the people who work on the system: staff, contractors, and anyone who can run, change or administer it. The new `chk-product-user-rules` asks whether people from outside the organization are given the rules of use in plain words, with no signature unless a law or contract asks. A system with no outside users says so. The split follows SP 800-53: PL-4's discussion calls rules of behavior an access agreement for organizational users, says they are often not feasible for nonorganizational users, and points to AC-8 for them.
- **Two other questions meant staff and now say so.** `chk-security-training` and `chk-personnel-security` ask about the people who work on the system, not everyone who can use it.
- **`tools/settings_sheet.py`** writes the security settings questionnaire as a spreadsheet of every setting, with whether it applies. It then turns the filled-in answers into `evidence/security-settings.json`, holding only what the person answered, with where each setting is set and who checked it. Self-test step 29.
- **The first fallback rehearsal found a real gap.** Publishing the site to GitHub Pages served 371 of 374 files identically, but `actions/upload-pages-artifact` leaves out hidden files, so `/.well-known/baseline.json` would have been missing from the alternate site. The workflow now packs the bundle itself, hidden files included. The run is recorded in `evidence/fallback-rehearsal-2026-12-28.md`, and the rehearsal is run again once this is on main.
- Gate 14 holds the adopter's four cases for BL-PS-01. A staff gap and a product-user gap both leave the control partly met, and the record names which check failed.

## [0.27.0] — 2026-12-28

**Raise your number five at a time, and the Foundation does it first.** Validator 0.21.0, Protocol 0.5.2 and crosswalk 0.11.0 are unchanged. The maintainer reviewed and approved each document below and gave each answer; the AI agent drafted them (AI-USE.md section 4).

- **`tools/baseline_next.py`** reads any record and ranks the controls that do not pass yet by how many requirements each would make met, for each answer or fix it still needs. It prints the next five, with each check's question, the evidence it needs and a template to start from. It only reads and decides nothing. Self-test step 28.
- **`templates/remediation/`**: thirteen starting documents for the judgment checks most systems answer with a written plan or record (contingency, supply chain, retention, configuration, authorization to operate, legal register, training, maintenance, security architecture, audit records, incident reporting, external connections, personnel). The Foundation's own filled-in versions are in `evidence/` as worked examples.
- **The dashboard** shows the same next five.
- **ADOPTING.md, "Raise your number five at a time":** the loop, and the rule that a person approves the final text before anything is answered in their name.

- **Policies.** AI-USE.md 1.3 adds the risk tolerance and responsible-use objectives, the legal requirements on AI and how an AI system is retired, and uses "the maintainer" throughout. SECURITY.md gains "Who may have access, and what is expected of them": role risk, screening, who may do maintenance, duties and sanctions.
- **New records in `evidence/`:** the authorization to operate, the legal and contractual register, the contingency plan, the supply-chain risk plan, the retention schedule, the configuration management plan, the training records, maintenance, the security architecture and life cycle, audit records, the AI suppliers record, the AI impact and risk assessment, the device rules, and the access, identity and integrity policy. `evidence/policy-index.json` now names a policy for all 18 control families (PE is scoped out with its reason). DEPLOY.md lists every external connection, and SECURITY.md says who is told about an incident and how fast.
- **The AI inventory** records each agent's models, services, tooling and computing resources.
- **Plain HTTP now redirects to HTTPS** (`.htaccess`, tested on a local Apache), and the daily live site check confirms it.
- **`tools/nonpublic_scan.py`** searches every tracked file and file name for words held in a repository secret, which it never prints, on every pull request. Self-test step 27.
- **Answers recorded:** BL-RA-01, AI-01, AI-09, AI-15, PS-02, SC-09, PL-04, CA-03, CP-02, SR-02, MP-01, CM-01, AT-01, MA-01, IR-03, SA-02, AU-01, AI-06, AI-12, MP-02, AC-01 and PL-02 are now evidenced; the acceptable-use and policy approvals are renewed for the changed policies, with the earlier ones kept under `attestations/superseded/`.

The Foundation's record moves from 6 to 21 of the 74 controls that apply passing, and from 18 to 148 of the 551 requirements that apply evidenced as met (3% to 27%).
- **Nine answers are no, honestly.** An independent review found nine "yes" answers that the evidence did not fully support: terms accepted rather than signed, an authorization and an AI impact assessment made after the system was in use, account disabling that is reviewed rather than automated, no counterfeit-detection training, AI oversight by one person, an unrehearsed fallback, no proofing record for the founder, and a baseline that does not yet include outside settings. The maintainer changed each to no; each is a finding with a plan. Before that change the record read 240 of 551.
- **Ready for the next answers:** `docs/remote-working.md` (approved), `evidence/counterfeit-awareness.md` (a training module, not yet recorded as taken) and a manual `fallback rehearsal` workflow that publishes the site to GitHub Pages at its github.io address and checks it byte for byte, without touching DNS.
- **Review fixes:** the self-validation now opens an issue when it fails on main or on schedule; the nonpublic scan never prints a path that holds a term and matches whole words only; the planner's counts and gains are tested against the dashboard's.

## [0.26.0] — 2026-12-28

**A dashboard, security headers, the Foundation's AI inventory, and two checks that answered wrongly.** Validator 0.21.0. Protocol 0.5.2 and crosswalk 0.11.0 are unchanged.

- **`tools/baseline_dashboard.py`** writes one HTML page from a record:
  - a scorecard of requirements (in the standards, apply here, met) beside one of Baseline's controls (in all, apply here, passing), and how the requirements map onto the controls;
  - how many of the requirements that apply are evidenced as met, waiting on a person's answer or held back by a failing control, for each standard, as colored bars;
  - each control's status, failing first, with a status filter.

  The page loads nothing from anywhere and the tool makes no network call, so it can stay wherever the record is kept. Its percentage is the share evidenced as met, not a compliance score. An example is at `examples/example-dashboard.html`. Self-test step 27 checks that the example is reproducible and self-contained.
- **Security headers for the site.** `tools/csp.py` writes them into `.htaccess`:
  - a Content Security Policy that lets a page run only this site's scripts and the inline scripts the pages ship, each named by its SHA-256 hash;
  - HSTS for a year;
  - nosniff, a strict referrer policy, no framing, and no camera, microphone, location or payment access.

  They sit inside `<IfModule mod_headers.c>`, so a host without that module serves the site as before. Self-test step 26 fails when a page's inline script changes until the headers are written again. Every page was loaded under the policy with no violation.
- **chk-tls-minimum-version could not conclude on OpenSSL 3, and did not test TLS 1.0.** OpenSSL 3, on current Linux and CI runners, prints "Secure Renegotiation IS NOT supported" when a server refuses an old handshake, and the check read those words as its own client being unable to probe. So every server came out inconclusive. OpenSSL 3 also will not offer TLS 1.1 at its default security level. Now:
  - TLS 1.1 and TLS 1.0 are each really offered, at a lowered client security level, and either completing is a failure;
  - only OpenSSL's own messages for an option or protocol it cannot use mean "unable to probe";
  - TLS 1.2 or TLS 1.3 completing passes, so a TLS 1.3-only server passes.

  Tested against local servers: TLS 1.2/1.3 and TLS 1.3-only pass; TLS 1.0-only, TLS 1.1-only, and TLS 1.0 with 1.2 fail.
- **chk-data-provenance-recorded failed on people's training.** A document named for people's training (the Foundation's own `checks/chk-security-training.json`, say) was read as model training data. Such a document is now left out, but only when nothing else in its path points at data: `data/phishing_training.csv` or a file under `datasets/` still counts.
- **The dashboard counts a requirement as applying only once that is decided.** A requirement whose applicability waits on a question about the system is shown as "may apply", not as applying.
- **The daily live site check now tests TLS and the security headers** from a GitHub runner that can reach the site: TLS 1.1 refused and TLS 1.2 or higher accepted, and every page sending each header exactly as `.htaccess` sets it (`tools/csp.py --live`). A failure opens an issue.
- **The Foundation's AI inventory.** `ai-inventory.json` names the development agent and the review agent, with their purpose, owner, data and autonomy. BL-AI-01's statement is updated to match, as a draft for the maintainer's approval.

## [0.25.0] — 2026-12-27

**Results that were hidden or faked are fixed.** Validator 0.20.0, discovery 0.2.0. Protocol 0.5.2 and crosswalk 0.11.0 are unchanged. Every item comes from the independent review of 0.24.0. Each was reproduced before it was fixed, and a second review of the fixes found more, which are fixed here too.

- **Every open finding reaches the SOC 2, HIPAA and NIST outputs.** A finding reached a standard only through its control's mappings, so 23 of the example's 33 open findings were missing from the SOC 2 matrix: the open admin interface, malware and remote access among them. A finding whose control maps nothing in the standard, or only requirements the record rules out, is now listed in a table and a sheet of its own, "Other open findings". (The ISO 27001 and ISO 42001 risk treatment plans already listed every finding.)
- **Four check scripts no longer pass falsely.** Each now reads one resource at a time, with comments, tag maps and non-resource blocks set aside, through a new helper, `tools/checks/infra_scan.py`.
  - *Encryption at rest* judges each datastore by its own declaration:
    - Another resource's KMS key, a longer attribute such as `performance_insights_kms_key_id`, a tag, a comment and an output block no longer count.
    - CloudFormation is read by its structure, so Properties written before Type belong to the right resource. EFS, ElastiCache, Redshift and DocumentDB are now read.
    - Encryption set by a variable or reference is inconclusive.
    - Stores the provider always encrypts (DynamoDB, Cloud SQL, Azure Storage, and S3 since 2023) are named as encrypted by default.
  - *Least functionality* reads each world-open rule with its own ports:
    - A trailing comment no longer hides one.
    - Only single ports 80 and 443 count as public web. A range such as 80–443, every protocol, or ports set by a variable or loop all fail.
    - Outbound rules are recognized in their common forms: egress blocks, `type = "egress"` rules, egress-rule resources, CloudFormation and Kubernetes egress, and GCP `direction = "EGRESS"`.
    - Azure rules open to `*` or `Internet` are read.
  - *Audit logging* needs an actor, an action and a time in one file, outside comments, in any letter case. It reads logger and logging code too. It no longer counts CHANGELOG, catalog or blog files, or prose documentation.
  - *Authorization* counts a configuration file only when it is written in a policy engine's own format: a Cerbos policy, Cedar's JSON form or a Casbin model. A keyword in a comment, a folder called policies and repository settings under `.github/` no longer count.
- **Detection.**
  - *Data provenance* reads words in file names, so `constraints.txt` is no longer a training artefact.
  - When the validator runs them, the *AI checks* read discovery's own answer, so the two cannot disagree. Run on their own, they search for the names discovery detects, less a few that are also ordinary words.
  - Model files (.onnx, .gguf, .safetensors, .pth, .tflite, .mlmodel, .keras) are detected, large ones by name. A .pt, pickle or joblib file is a sign, so the question is still asked.
- **HIPAA:**
  - A failed addressable specification now pulls its standard down. A recorded acceptance of an addressable specification is the documented decision 164.306(d)(3) asks for, so it does not. The record cannot show the equivalent measure (d)(3) also asks for; the accountable person records that.
  - A standard or required specification cannot be accepted as a risk, so an accepted deviation on one reads as not implemented (164.306(d)(2)).
- **ISO 27001 and ISO 42001 clauses.** A clause that a Baseline control answers now also carries the register's problems with the documents it names, such as a stale approval. With no document for it in the register, it is not Met.
- **Discovery:**
  - An answer of no beside signs that the fact may be true is now marked in the record and the report, which cite the signs. A table named patients, and medical record, diagnosis or ICD-10 columns, are now signs of health information.
  - A `discovery_exclude` entry that hides the system's own source code is reported. `output_paths` is not.
- **AI RMF titles.** The NIST AI RMF profile now shows a short title for each of the 72 subcategories, paraphrased from the AI RMF 1.0 core.
- **Self-tests:**
  - Gate 13 has 32 cases, one for each false pass or false fail found.
  - Gate 19 adds the new signs and warnings: 164 cases, 27 mutations.
  - Gate 22 checks the other open findings and the HIPAA rules: 101 cases, 92 mutations.
  - Gate 23 checks the clause rules: 82 cases, 21 mutations.

## [0.24.1] — 2026-12-27

**The site says what Baseline is, and what it is not yet.** Protocol 0.5.2 (an editorial change to §8: the self-run mark's name). Crosswalk 0.11.0 and validator 0.19.0 are unchanged. The wording follows an independent review of the site, and the maintainer approved it.

- **A new home page opening.** "One run. Seven standards. Every answer cited." It says what the toolkit does and that it shows evidence rather than certifying. Calls to action lead to running it and to the auditor outputs.
- **New sections on the home page:**
  - *What you get*, with a link to each auditor output;
  - *Scale and scope*: 7 standards, 713 requirements linked to a control, 84 controls, 153 checks (44 automatic, 109 answered by a person), and what discovery can and cannot see;
  - *Where Baseline stands*: the mappings are AI-drafted proposals not yet independently reviewed, there is one maintainer, no outside adopter is on the current version yet, the record format may still change, and it is not a certification.
- **Claims corrected.**
  - "Compliant with security standards" is gone from the home page, its description and the README.
  - The FedRAMP chip is removed: FedRAMP is not mapped. "800-171 → CMMC" now reads "Rev 3", since CMMC assesses Rev 2.
  - The unsourced cost figure is removed.
  - "Verified independently" now reads "Checkable by anyone".
  - The ISO/IEC 42006 and AICPA TQA 9561 statements are attributed to secondary sources.
  - The GenAI Profile is no longer listed, because none of it is mapped.
  - The Partner Network, Baseline Cloud and the Certified tier are described as planned.
  - The coverage page says "linked to a control" and "have a check defined" rather than "tested". It says how many facts discovery can detect (12 of 32, with 3 more following from others) instead of "32 facts found".
- **The self-run mark is renamed "Baseline Self-run".** It was "Baseline Verified — Attested", and "Verified" suggested that someone other than the organization had checked the result. The tier is still called Attested. New mark files replace the old ones in `brand/`, and Protocol §8 says a self-run result must not be described as verified.
- **Plain words.** "Deterministic" and "judgment" checks are now "automatic" and "a person's answer" on the site.
- **Every example page** carries a banner saying it is a fictional system.
- **Navigation.** The same menu on the home page, pricing and Registry: Coverage, Try it, For auditors, Registry, Status, Pricing, GitHub. On phones the menu wraps below the name instead of disappearing.
- **Readability.**
  - Muted text now has at least 4.5:1 contrast, and the accent colour used for text was darkened to match.
  - The home page, pricing, check registry and Registry pages follow the system's dark mode, as the other pages already did.

## [0.24.0] — 2026-12-27

**An auditor's output for every standard.** Validator 0.19.0. Protocol 0.5.1 and crosswalk 0.11.0 are unchanged. Every framework Baseline maps now has an output in the form its auditor or reviewer works from: ISO 27001, ISO 42001, ISO 9001 and SOC 2 already had one, and this release adds the rest.

- **`--auditor-output hipaa`: a HIPAA safeguard matrix.** One row for each of the Security Rule's 65 standards and implementation specifications. Each row says:
  - whether it is a standard, or a required or addressable specification;
  - whether it applies;
  - how it is met and tested, and the result;
  - what the rule asks. An addressable specification not yet implemented must be assessed, and either implemented or its reason documented, with an equivalent measure where reasonable and appropriate (45 CFR 164.306(d)(3)).

  A standard reads no better than its required specifications that apply, because it is met only with them (164.306(c)). A requirement scoped out here, the standard or a required specification, counts as not assessed. A required specification waiting on a decision is named on the standard's row, and a standard whose own controls pass then reads "Decision needed", not implemented. Evidence recorded against a standard by its paragraph, such as 164.308(a)(3), is shown on the standard's row. A second sheet lists the findings as conditions not met, as input to the organization's own risk analysis. The catalog now records each HIPAA entry's type: 22 standards, 21 required and 22 addressable specifications. HHS's January 2025 proposal to remove the addressable category is not final, so the matrix follows the rule in force.
- **`--auditor-output nist_800_53` and `nist_800_171`: a system security plan summary and POA&M** for the SP 800-53 moderate baseline (enhancements included) and for SP 800-171 Rev. 3. Each requirement shows whether it applies, the stated implementation status, the controls that meet it and who is responsible, how it was tested and the result, and its POA&M items. There is no SPRS score: DoD scores SP 800-171 Rev. 2, which its contracts still require, and Baseline assesses Rev. 3.
- **`--auditor-output nist_ai_rmf`: an AI RMF current profile** for its 72 subcategories.
- **The stated status** covers every status a statement can give: implemented, alternative implementation, partially implemented, planned and not applicable. Each row shows the worst among its controls. A requirement with no Baseline control yet reads "not stated", never "planned". The POA&M's weakness column says what is not met.
- **Every output refuses a record that disagrees with itself,** as the SOC 2 matrix does. The SOC 2 matrix now refuses the new cases too. It refuses:
  - a control or check the record does not hold;
  - a status that differs from the control's;
  - a requirement shown as implemented beside a failed test or an open finding;
  - a reason missing where one is needed;
  - a requirement shown as scoped out while its controls apply;
  - one shown as untested while it lists controls;
  - one shown as tested while all of its controls are declared not applicable;
  - a finding on a requirement that does not apply. An SP 800-53 finding on a control outside the moderate baseline is listed in the POA&M, on no row.
- **Self-test gate 22** reads every new output back, as Markdown and as a workbook, against the example record. It works out what each column should say on its own: types and safeguard groups from its own lists, evidence through the aliases, stated status, roles, what the rule asks, and the findings. It also tests:
  - a record in which the Security Rule applies, with its findings;
  - a record whose statements give every status;
  - a standard whose own controls pass, over required specifications scoped out or waiting on a decision;
  - rows with no Baseline control yet;
  - a finding that cites a HIPAA paragraph, as the crosswalk maps do;
  - the hostile record and the independent tier;
  - refusals for each output.

  It now has 98 cases and catches 85 of 85 mutations. A mutation can now be aimed at one function, where several outputs share a line.
- **Examples** of all four are published as Markdown and as readable pages. The coverage page lists each framework's output.

## [0.23.0] — 2026-12-27

**The Foundation's own facts made consistent.** Protocol 0.5.1, crosswalk 0.11.0 and validator 0.18.0 are unchanged.

- **Vulnerability reports are inside the Foundation's boundary.** SECURITY.md takes reports two ways: by email, and as a private GitHub security advisory. A private advisory is held in this repository, which is inside the boundary, with the reporter's GitHub identity. The Foundation's record said its system holds confidential information (the reports) but no personal information (because reports "arrive by email"). The maintainer now answers that personal information is held too. This puts ISO 27001 A.5.34 and BL-PT-01 in scope. Its statement says what is held and that how it is protected and kept is not yet recorded. The SOC 2 privacy criteria stay out of scope: the Foundation has made no privacy commitments for a SOC 2 report to cover.
- **The Foundation's statements** for BL-RA-02 and BL-PT-02 to BL-PT-04 now describe both reporting routes.

## [0.22.0] — 2026-12-26

**SP 800-53 enhancements.** Protocol 0.5.1 (editorial), crosswalk 0.11.0 and validator 0.18.0.

- **The moderate baseline's control enhancements are counted and mapped.** All 110 enhancements, such as AC-2(1) and SC-7(5), now count alongside the 177 base controls. The 105 that had no Baseline control now have one. SP 800-53 is 287 of 287, and every counted requirement in the seven frameworks is mapped: 713 of 713.
- **An enhancement follows its base control unless a rule names it.** The applicability rules decide an enhancement by its base control's rule: AC-18(1) follows AC-18, which applies where wireless networking is in use. AC-18(3) has a rule of its own: turning off unused built-in wireless matters most where no wireless network is run. A mapping to an enhancement still also counts for its base control.
- **How they are evidenced:**
  - Where the control that covers the base control is a settings control, an existing setting that does what the enhancement asks now serves it. For example, `remote.encrypted` serves AC-17(2), and `network.deny_by_default` serves SC-7(5).
  - Elsewhere, a new judgment check names the enhancement's elements. There are 29 of them, such as account management automation, least privilege, monitoring automation, backup integrity, continuity planning, password and outside authenticators, acquisition and supply chain.
  - One control is new: BL-SC-09, connections to outside networks (SC-7(3), (4), (7) and (8)).
  - There are now 84 controls and 153 checks: 44 deterministic and 109 judgment. Three controls that had only scripted checks are now mixed: BL-IA-01, BL-CM-03 and BL-RA-01.
- **An enhancement credits its base control only where nothing maps the base.** A control that maps an enhancement no longer counts as testing the base control too, unless no control maps the base directly (IA-2 is tested through IA-2(1) and its siblings). Otherwise an unrelated control could keep a base control "checked" after the controls that test it were scoped out.
- **A person's ruling reaches the enhancements.** An override saying a base control does not apply rules out its enhancements too, with the same reason, except one that a rule of its own decides. An enhancement with no rule of its own that is said to apply under a base said not to is reported.
- **AC-18(3)** (turn off unused built-in wireless) has its own rule. It applies where the organization manages devices or hardware, not only where it runs a wireless network. There are now 75 rules.
- **Validator 0.18.0.** The record decides each enhancement in its own right, and a finding's references follow that.
- **Protocol 0.5.1, editorial.** §3.10 described the requirements list as "the moderate baseline's base controls, plus SOC 2's optional categories". It now says what the list counts: the moderate baseline's controls and their enhancements, and every SOC 2 criterion. The rule itself is unchanged.
- **Proposals, not reviewed mappings.** An AI agent drafted these mappings, and they are published for review in `catalog/crosswalk-0.11.0-notes.md`.
- **Self-test gates 18 and 19** now take an enhancement's mappings out with its base control when they open a gap. Gate 19 checks an enhancement's rule, a base control's override and how base controls are credited, and that the validator resolves an enhancement decided in its own right to itself. It has five new mutations, each of which must be caught. Gate 18 stops with a message if another control comes to map its gap requirements.
- **The pricing page** showed crosswalk 0.6.0. It now shows the current versions.

## [0.21.0] — 2026-12-26

**All of SOC 2.** Crosswalk 0.10.0 and validator 0.17.0. Protocol 0.5.0 is unchanged.

- **The optional SOC 2 categories are mapped.** The 25 optional criteria with no Baseline control now have one:
  - availability, A1.1;
  - confidentiality, C1.1 and C1.2;
  - processing integrity, PI1.1 to PI1.5;
  - privacy, P1.1 to P8.1.
- **All 61 SOC 2 criteria are now counted,** not only the 33 common criteria. Every counted requirement in the seven frameworks has a Baseline control: 603 of 603. Each optional category still applies only when the organization includes it in its examination. The scope file's facts record that.
- **Four new controls, all judgment:**
  - BL-PI-01: processing is specified, and its inputs, processing, outputs and stored data are complete and accurate.
  - BL-PT-02: people are told how their personal information is used, and choose.
  - BL-PT-03: people can see, correct and ask about their personal information.
  - BL-PT-04: disclosures of personal information are authorized and recorded, and breaches are notified.
- **Four controls extended:**
  - BL-SC-05: capacity, A1.1. It is served by its existing capacity settings.
  - BL-RA-02: confidential information identified and protected from disclosure, erasure and destruction, C1.1.
  - BL-MP-01: confidential information disposed of, C1.2.
  - BL-PT-01: collection, retention and disposal of personal information, P3.1, P4.2 and P4.3.
- **Eight new judgment checks,** for 124 in all: 44 deterministic and 80 judgment. There are now 83 controls.
- **Proposals, not reviewed mappings.** An AI agent drafted these mappings, and they are published as proposals for review in `catalog/crosswalk-0.10.0-notes.md`.
- **Self-tests that compare dates stay inside one UTC day.** Five gates work out "today" once and compare it with dates the validator writes. A run that crossed midnight UTC failed for no fault in the product, as this release's first CI run did. Each gate now waits until just after midnight if it starts within 30 minutes of it (`tools/selftest_clock.py`).
- **The Foundation's own record** scopes out the four new controls. Its system processes nothing for others and holds no personal information.
- **A requirement the system's facts rule out now reads "Not applicable"** in the record's per-standard results, with the reason, whatever its controls' results. A finding no longer lists it among what it affects; it keeps it under `affects_ruled_out`, and says so. The OSCAL assessment results assess no SP 800-53 objective the facts rule out, and report section 2.1 counts such requirements as Not applicable. Until now, a SOC 2 criterion outside a system's scope could show as an exception. Validator 0.17.0. The artifact schema documents the new `not_applicable_because` field. Self-test gate 22 checks this on the example record, including HIPAA paragraph names and the OSCAL results. The gate now has 65 cases.

## [0.20.0] — 2026-12-26

**A SOC 2 controls matrix.** Validator 0.16.0. Protocol 0.5.0 and crosswalk 0.9.0 are unchanged.

- **`--auditor-output soc2`** writes `soc2-controls-matrix.md` and `.xlsx` beside the report. There is one row for each Trust Services Criterion the record decides: the common criteria, then the optional categories. Each row gives:
  - whether the criterion is in scope, and why not when it is not;
  - the Baseline controls that meet it, with the organization's statement of how;
  - how each control was tested, by script or by a person's attested answer, and the result;
  - the evidence, and the findings that are exceptions to it.
- **Two more sheets.** The workbook also lists the exceptions, with owners and due dates, and describes the system (its boundary and components) as a starting point for the system description that management prepares.
- **Honest limits.** The matrix is a readiness view, not a SOC 2 report, and expresses no opinion: only a licensed CPA firm examines and reports. One record is one point in time. A Type 2 examination tests operation across a period, so every run's record across it is part of that evidence. A common criterion that does not apply to the system, such as physical access carved out to a provider, is shown as not applicable with its reason, never as out of scope.
- **The matrix must agree with the record, or it is not written.** The result for each criterion is the worst result among its controls. The tool refuses rather than shows:
  - a status or check result it does not know;
  - a control or check the record does not hold;
  - a criterion's status that differs from its control's;
  - a criterion shown as implemented beside a failed test or an open finding;
  - a finding on a criterion the record does not decide;
  - a criterion out of scope without the record's reason.
- **Statements of Applicability** now escape every cell, and refuse a record whose applicability lists no requirements. A requirement with no Baseline control now says the organization *must* evidence it directly.
- **Self-test gate 22** adds SOC 2 cases. It reads the Markdown and the workbook back cell by cell against what the record says, including the exceptions. It also uses a record that reaches every state and status, a record whose ids, titles and reasons carry pipes, newlines and markup, a record from the independent tier, and nine refusals. Twenty-seven new mutations, from a hidden failing criterion to a dropped reason, must each be caught. The gate now has 58 cases and 43 mutations.
- **The example matrix** is at `/examples/soc2-controls-matrix.md` and as a readable page. The coverage page lists SOC 2's output.
- **The home page's AI card** now says fifteen AI controls, five of them checked at least in part by running code. It said ten and six.

## [0.19.0] — 2026-12-26

**Readable documents.** Protocol 0.5.0, crosswalk 0.9.0 and validator 0.15.0 are unchanged.

- **Readable pages.** The Protocol, the adoption guide, the changelog and the three example auditor reports are now also published as readable pages:
  - `/spec/`
  - `/adopting/`
  - `/changelog/`
  - `/examples/*.html`

  Each page has a table of contents, linkable headings, the site's look, dark mode and print styles. The Markdown stays the source: tools and agents read it, it is what is versioned, and each page links back to it. `tools/render_docs.py` renders the pages with the standard library only.
- **The renderer cannot inject markup.** It escapes everything it does not render, in every place text can appear: paragraphs, list items, quotes, tables, headings and link labels. It keeps only https and mailto links, and links within the repository. A link with a backslash, a space or a control character is never kept, because a browser can read it as pointing elsewhere. Links to rendered documents point to their pages, and a link to a folder with no page points to its README.
- **Every link on the pages is checked.** `--check` fails if a page no longer matches its Markdown, if a link within the site reaches no file or names an anchor that does not exist, or if the Markdown holds a link the renderer would drop.
- **Self-test gate 25** (`tools/selftest_docs.py`) checks that every page is exactly what its Markdown renders to, and that hostile text, unsafe links and raw HTML stay inert. It then breaks the renderer ten ways, each of which must be caught.
- **The AI checks no longer read prose as code.** The four checks that ask whether a system uses an AI library matched an import word and a library name anywhere on a line. A rendered page puts each paragraph on one line, so ordinary prose matched. Each import form is now matched as code writes it, at the start of its line: Python `from`/`import`, Java `import`, Rust `use`, and JavaScript `import ... from` and `require`.
- **Home page links go to the readable pages.** The links to the spec, the adoption guide and the changelog now open the new pages.
- **Labels no longer look like buttons.** The small labels on the six cards ("Open spec", now "Open standard · CC BY 4.0", and the rest) had a boxed style that made them look like buttons. They are now plain captions.

## [0.18.0] — 2026-12-26

**Every counted requirement mapped, and a one-page summary.** Crosswalk 0.9.0. Protocol 0.5.0 and validator 0.15.0 are unchanged.

- **575 of 575.** Every requirement Baseline counts in the seven frameworks now has a Baseline control behind it. "Counted" is the part of each framework Baseline maps in full: the SP 800-53 moderate baseline's base controls, the current SP 800-171 r3 requirements, ISO 27001 Annex A, the SOC 2 common criteria, the HIPAA Security Rule, ISO 42001 Annex A and the NIST AI RMF subcategories. The optional SOC 2 categories are decided for each system, but most are not mapped yet.
- **Six new controls, with one judgment check each:**
  - BL-AC-08: published content is checked for nonpublic information.
  - BL-AT-01: security, role-based, incident and contingency training, with records.
  - BL-CA-03: a senior official authorizes the system to operate.
  - BL-CM-05: component inventory and where information lives.
  - BL-MA-01: maintenance is controlled, timely and done by authorized people, or is inherited from a provider.
  - BL-PT-01: personal information is protected, and its use is limited (ISO 27001 A.5.34, SOC 2 P4.1).
- **Nine controls extended:**
  - BL-AC-01: identity proofing before an account is given.
  - BL-AU-01: audit record generation.
  - BL-AU-02: audit reduction and reporting.
  - BL-CA-01: alerts when logging fails.
  - BL-CM-01: a configuration management plan.
  - BL-CM-02: the security and privacy impact of a change is analysed before it is approved.
  - BL-CP-01: an exact copy before equipment holding health information is moved.
  - BL-PL-02: six-year retention of security documentation.
  - BL-SC-01: authentication to cryptographic modules.
- **General requirements no longer rest on AI controls alone.** Eight general requirements were mapped only through AI controls, so a system without AI had nothing testing them. Each now also maps to a general control: AT-2, A.6.3 and CC1.4 to BL-AT-01; CM-8 and A.5.9 to BL-CM-05; CM-4 to BL-CM-02; A.5.34 and SOC 2 P4.1 to BL-PT-01. No requirement now carries a plan.
- **Proposals, not reviewed mappings.** The mappings were drafted by an AI agent and are published as proposals for review, in `catalog/crosswalk-0.9.0-notes.md`. Full mapping does not mean every requirement is tested by a script. Many are answered by an accountable person with cited evidence.
- **One-page summary** at `/coverage/`. It shows, for each framework:
  - how many requirements are mapped, and by how many Baseline controls;
  - which auditor outputs exist;
  - for the example system, how many apply, how many are tested, and how many wait on an answer.

  The example counts on each row cover only the requirements that row counts. The page also explains how Baseline decides what applies: it discovers facts from the repository, a set of rules decides which requirements apply and never treats an unknown fact as a no, and checks run only for what applies. Every number is generated from the catalog by `tools/coverage_page.py`, and a framework shows 100% only when every requirement is mapped. Self-test gate 24 fails if the page and the catalog disagree. The page reads in light and dark mode, on a phone, and prints on one sheet.
- **The Foundation's own record** gains statements for the new controls. They say what is not yet evidenced. BL-PT-01 is scoped out: the system holds no personal information.
- **Self-test gates 18 and 19 keep testing gaps.** With every counted requirement mapped, the shipped catalog has no unmapped or AI-only requirement left. The gates now open such gaps in a scratch copy of the catalog, so the cases for plans and general plans still run, and they check that a mutation fails for its own reason.

## [0.17.0] — 2026-12-26

**ISO/IEC 42001 for auditors.** Crosswalk 0.8.0 and validator 0.15.0. Protocol 0.5.0 is unchanged.

- **Full mapping of ISO 42001 Annex A and the NIST AI RMF.** All 38 ISO/IEC 42001:2023 Annex A controls, and all 72 NIST AI RMF 1.0 subcategories Baseline lists, now have a Baseline control behind them.
  - Five new AI controls, with 11 judgment checks:
    - BL-AI-11: concerns raised, and outside parties informed.
    - BL-AI-12: AI risks and impacts assessed and treated, with human oversight defined.
    - BL-AI-13: AI developed to a specification, and able to be switched off.
    - BL-AI-14: AI performance and trustworthiness measured and monitored.
    - BL-AI-15: users and interested parties informed.
  - Four controls extended, with one judgment check each:
    - BL-AI-01: tooling.
    - BL-AI-06: third-party components and pre-trained models.
    - BL-AI-09: policy review, risk tolerance and decommissioning.
    - BL-AI-10: data resources and preparation.
  - The mappings were drafted by an AI agent and are published as proposals for review. They are listed in `catalog/crosswalk-0.8.0-notes.md`.
- **Auditor output for ISO 42001.** `--auditor-output iso_42001` writes three things, using the same engine and rules as ISO 27001:
  - a Statement of Applicability for the 38 Annex A controls;
  - the risk treatment plan;
  - clauses 4 to 10, including the AI-specific ones: AI risk assessment, AI risk treatment and AI system impact assessment (6.1.2 to 6.1.4, and 8.2 to 8.4).

  The AI controls are the main evidence. Register items that serve `ai` count for clauses no AI control tests. As in ISO 27001, no clause from 4 to 10 can be excluded.
- **The Foundation's own record** gains statements for the five new controls. They say plainly what is not yet evidenced. The Foundation's system contains no AI; the agent that helps build it sits outside the system.
- **Weak mappings moved.** A separate review, by another AI agent, found eight earlier AI mappings that fit poorly. They were moved to where they fit:
  - ISO 42001 A.6.2.8 (event logs) to BL-AI-05;
  - A.4.5 (human resources) to BL-AI-12;
  - AI RMF GOVERN 1.2 to BL-AI-09;
  - MAP 1.5 to BL-AI-12;
  - MAP 2.2 to BL-AI-15;
  - MEASURE 2.6 and MANAGE 2.2 to BL-AI-14;
  - MEASURE 3.3 to BL-AI-11.

  Separately, A.6.2.4 and A.6.2.6 were added to BL-AI-14. The new questions were also widened so that each mapped subcategory's substance is asked. Evaluation results must now be given for each characteristic, not with one yes for all of them.
- **Clauses that need more than a control.** Clause 6.1.3 (risk treatment) is not Met while any Annex A control waits on a decision. ISO 42001's scope (4.3) and documented information (7.5) are answered from the register, not from an AI control alone.
- **The checks page** lists all 101 checks.
- **OSCAL validation retries a failed download.** Three deploys failed when the CI runner could not download NIST's resolved profile. The workspace import now retries that download twice, with a pause. Any other failure, or a third failed download, still fails the check.

**Self-test gate 22** adds ISO 42001 cases:
- every Annex A row follows the record;
- inclusions point to the AI risk assessment;
- the first page, the AI clauses and the workbook are right.

## [0.16.0] — 2026-12-26

**ISO 9001:2026, and one register for every management system.** This release ships validator 0.14.0. Protocol 0.5.0 and crosswalk 0.7.0 are unchanged.

- **The management-system register.** An organization lists its management-system documents and records once, in `evidence/management-system.json`, whatever tool it keeps them in. Typical entries are policies, objectives, scope, risk register, competence records, the internal audit programme, management reviews, customer feedback and corrective actions. Each entry says:
  - which management systems it serves (quality, security, AI);
  - where it is: a committed file, or an https address;
  - its owner, its human approver and its approval date;
  - for a record, the date of its latest entry.

  Software checks only what software can: that the item is listed where someone else can open it (a file committed at HEAD, not merely staged, or a well-formed https address), that its owner and approver are roles of the system, that it is recorded as approved by a person, and that it is current by calendar months. Two items sharing an id do not count, and nothing counts unless the register itself is committed in the target and unchanged since the last commit, because an uncommitted entry cannot be traced to a commit. A malformed register is reported, never allowed to stop the outputs. An item counts only for the management systems it says it serves, so a security policy never answers a quality clause. One item can serve two standards without being entered twice.
- **Judgments only a person can make.** Some clauses ask for a judgment: whether the quality policy suits the organization, whether people are competent, whether customers are satisfied, whether management review reached decisions, and whether audits were independent. These are recorded in the register's `judgments` as a person's current yes or no. Until then such a clause is "Needs a person". It is never Met on software alone, and a judgment recorded as an AI agent's never counts. Baseline reads what the committed register says; it cannot verify who wrote it, which is what the commit history and the signatory record are for.
- **The ISO 9001 evidence map.** `--auditor-output iso_9001` writes `iso_9001-evidence-map.md` and an `.xlsx` file.
  - Every requirement clause from 4 to 10 gets one result: Met, Partial, Missing, Needs a person or Not applicable. None is left out.
  - Each row gives the evidence and where it is, its dates, its owner, how it was checked, the gap and the next step.
  - The first page states the edition and the sources of its clause numbers, the scope, the record, the limits, and whether anyone independent has reviewed the evidence. Where one role is accountable for everything, it calls for an outside reviewer.
  - Not applicable is allowed only where the standard lets a requirement be excluded (design and development, measuring resources, customer property, post-delivery), and only with a dated, written reason recorded as one of the system's people's. Supplier control, identification and preservation apply to any service and cannot be excluded.
  - Baseline's security tests can lower an ISO 9001 result but never raise one.
  - Baseline's own wording never says "compliant" or "certified".
- **Clause numbers.** The ISO 9001:2026 numbers (6.1 split into 6.1.1 to 6.1.3; continual improvement now 10.1; no 10.3) come from two independent published clause-by-clause summaries that agree with each other. They are not taken from the standard itself, and the output asks readers to confirm them against a licensed copy.
- **ISO 27001 uses the register too.** The clause 4–10 table now counts security items from the register for clauses no Baseline control tests, such as context, objectives, competence and awareness.
- **Templates for small teams** (`templates/management-system/`): quality policy, quality objectives, supplier criteria, management review record and corrective action with its follow-up check.
- **An example** for a fictional system: `examples/management-system.example.json` and `examples/iso_9001-evidence-map.md`.

**Self-test gate 23** (`tools/selftest_management.py`, 80 cases) checks all of the above, including malformed registers, duplicate ids, staged files, registers edited after their commit or kept outside the repository, address tricks and leap-year dates, and then breaks the engine 19 ways, each of which must be caught. An independent review of this release found ways to reach Met that are now closed, and checks for them.

## [0.15.0] — 2026-12-26

**ISO/IEC 27001:2022 for auditors.** This release brings crosswalk 0.7.0 and validator 0.13.0; Protocol 0.5.0 is unchanged.

- **Every Annex A control has a Baseline control behind it (93 of 93).** 14 new controls and 5 extended ones close the 48 Annex A controls that were still unmapped. Between them they add 28 judgment checks.
  - The new controls cover security roles and management review, segregation of duties, incident reporting, secure development and architecture, rules of use, devices and media, risk assessment and classification, suppliers and cloud services, continuity, legal requirements, records and deletion, personnel security, physical security, and the supply chain.
  - People and premises are asked about, never assumed. A cloud-run system records which physical protection it inherits and from whose assurance.
  - SOC 2's common criteria are now mapped in full too (33 of 33).
  - These mappings were drafted by an AI agent and are published as proposals for review, like the rest of the crosswalk (status: seed). `catalog/crosswalk-0.7.0-notes.md` gives each mapping with its source.
- **Auditor outputs.** The validator's new option `--auditor-output iso_27001` (or `tools/auditor_outputs.py`) writes three things, as Markdown and as an Excel workbook:
  - the Statement of Applicability (clause 6.1.3 d);
  - the risk treatment plan (6.1.3 e);
  - a table of the management-system clauses 4 to 10.

  How they are built:
  - Every row comes from the record, so the outputs cannot disagree with the results.
  - A control is excluded only for the reason the record gives. A control that applies but whose Baseline controls are scoped out stays applicable and shows as not tested here. One waiting on an answer shows as "decision needed". A status the tool does not know is refused, never skipped.
  - Each clause gets one result: Met, Partial, Missing, Needs a person or Not applicable. Inconclusive evidence is never Met, an accepted deviation is never Met, and a clause only a person can judge is Met only when a person's attested answer is behind it. ISO 27001 allows no clause from 4 to 10 to be excluded, so none is ever Not applicable there.
  - The first page states the edition, the scope, the record and the limits. Baseline's own wording never says "compliant" or "certified".
  - The workbook is built with the standard library and is the same bytes from the same record.
- **A shared management-system layer.** `catalog/management-system-clauses.json` records the evidence for clauses 4 to 10 once, then judges it separately for each standard. ISO 27001 is judged today. Other standards that share the structure, such as ISO 9001:2026, can be added without collecting the evidence again, and a security scope or policy is never taken as answering a quality one.
- **The Foundation's own record** gains implementation statements for the 14 new controls. Most say plainly that the control is not yet evidenced. Its new judgment checks wait on the maintainer's answers.
- **The checks page** now lists all 86 checks.

**Self-test gate 22** (`tools/selftest_auditor.py`) checks the following, then breaks the tool 11 ways and must notice each one:
- Every Annex A control has exactly one row, and each row's status follows from the record.
- No exclusion lacks its reason.
- Every clause result obeys the rules above.
- The workbook reads back cell for cell, survives hostile text, and is reproducible.
- The output never says compliant or certified.

## [0.14.0] — 2026-12-25

**Registry 0.3.0: sealed entries.** Protocol 0.5.0, crosswalk 0.6.0 and validator 0.12.0 are
unchanged. A public list of who uses a security baseline, with each system's results, tells
an attacker where to look. From this release an organization's entry is sealed, and only a
count is public.

- **Sealed entries.** `tools/registry_entry.py artifact.json --unlisted` writes
  `baseline-registry-entry.json`: the entry, encrypted with keys derived from a registry ID.
  - The entry holds the tier, the run and registration dates, the protocol and crosswalk
    versions, the executor type, the result counts and the artifact's SHA-256.
  - It names no organization, system, boundary or framework (`registry/unlisted.schema.json`).
- **Two secrets.** The tool shows two secrets once, on the terminal, and stores neither:
  - an owner key, which the organization keeps;
  - the registry ID, derived from the owner key, which the organization shares.

  The ID opens the entry. Only the owner key can replace it (`--replaces`) or withdraw it
  (`--withdraw`):
  - each entry is published with the SHA-256 of a withdraw token that only the owner key
    gives. The entry's MAC covers that check, so if it is swapped in transit the entry fails
    to open, and readers see that something is wrong;
  - a withdrawn entry's name is kept, so it is never used again, and one old entry is
    replaced at most once.

  One gap remains, because the seal is symmetric: anyone holding the ID could make an entry
  under it before the real one is published. `--add` refuses the second entry, says the ID
  was given out early, and tells the Foundation to retire the name (`--retire`), so readers of
  that ID stop seeing the other entry. So the docs ask owners to keep the entry file private
  and to share the ID only once their entry is published and they have opened it themselves.
  Replacement and withdrawal files also carry the withdraw token.

  The tool refuses to run in CI, or anywhere without a terminal, unless told otherwise, so
  the secrets do not land in a log. Old owner keys are read from the terminal or standard
  input, never from the command line.
- **The seal.** The format is `baseline-registry-sealed-v1`, and it uses HMAC-SHA256 only:
  - a PRF in counter mode, and encrypt-then-MAC with independent keys;
  - a fresh nonce per seal;
  - the plaintext padded to 2048 bytes, so every entry is the same size.

  The toolkit stays standard-library only.
- **What is public.** `registry/unlisted.json` holds the sealed blobs under names derived from
  their IDs, and `registry/index.json` gives `systems_registered`.
  - Without an ID nothing in a blob can be read: not the results, the dates or the digest.
  - So an entry cannot be matched to a company, even by someone who holds its artifact.
- **Looking an entry up.** The organization shares its ID with whoever should see the entry.
  The Registry page (`registry/lookup.js`) works in the reader's browser:
  - it derives the entry's name and keys from the ID;
  - it fetches the whole store and opens the one entry locally;
  - it checks the entry against the schema before showing it.

  So the server never learns which entry was read, and the ID never leaves the page. The
  reader then hashes the `artifact.json` the organization gives them and compares.
- **Publishing.** Send the file, and nothing else, to hello@thebaselinefoundation.org.
  - The Foundation checks the file's shape with `--add … --check` and publishes it with
    `--add`.
  - It adds entries in a monthly batch, so commit times say nothing about when a company ran
    Baseline.
  - It deletes the email once the entry is published.
  - It cannot read entries, so the count is of the sealed entries it has received, and
    vouches for nothing more.
- **What stays visible.** Published entries stay in the repository's history as opaque blobs.
  In a small batch, a replacement's removal and addition could be guessed to be linked,
  though not to whom.
- **Listed entries.** A full, listed entry is still possible for an owner who wants it, as the
  Foundation's own is.
- **The Registry page and the home page** say the same. The listed-entries table now escapes
  quotes too, and links only https addresses.

**Self-test gate 21** (`tools/selftest_registry.py`, 55 cases and 10 mutations). It checks:

- that nothing readable leaks into a submission;
- that an entry opens only with its ID and only unaltered;
- that the Registry page's code, run under Node, opens exactly what the Python tool sealed and refuses an entry that breaks the schema;
- that only the owner key can withdraw or replace an entry;
- that the count matches what is published;
- that the tool will not show its secrets in CI or without a terminal.

## [0.13.0] — 2026-12-25

**Protocol 0.5.0, crosswalk 0.6.0, validator 0.12.0.** This is the tier-1 batch from the
coverage audit: 22 controls (54 in all), 23 checks, and 90 more mapped requirements. Adopters
will see 22 new controls. Each fails until the system records its settings, and each failure
lists exactly what is missing.

**Protocol 0.5.0 — attestations bound to a record (§3.11).** A judgment check that asks a
person to vouch for a record in the repository declares it in `evidence.binds`. Its attestation
carries the SHA-256 of each bound file as committed when attested (`binds`), so a checkout's
line endings do not matter. A yes is recorded as inconclusive
when a bound file is missing, unhashed or changed since, so a record edited after its
attestation is not covered by it. A no is not changed. The artifact shows both hashes. This is
additive: an existing attestation for a check with no `binds` is read as before. The validator
(0.12.0) implements it; the check and attestation schemas gain the field.

**Added — 22 controls:**
- **BL-AU-03:** security logs are kept long enough, protected from change and correctly timed.
- **BL-SC-03:** no administrative interface is open to the internet, and workloads are isolated.
- **BL-AC-06:** idle devices lock, idle sessions end, and sign-in shows a notice of authorized use.
- **BL-IA-03:** sign-in resists guessing and replay, and failed sign-ins are watched.
- **BL-IA-04:** every person has their own account, and authenticators are managed.
- **BL-AC-07:** remote access is authorized, encrypted, routed through managed points and monitored.
- **BL-AC-05:** privileged accounts and functions are limited to the people who need them.
- **BL-SI-02:** malicious code is detected and stopped where it can enter.
- **BL-SA-03:** components are still supported by their makers.
- **BL-SC-06:** certificates and DNS are trustworthy.
- **BL-SC-08:** development, test and production are kept apart.
- **BL-SC-07:** sensitive data is masked where it need not be seen, and test data is protected.
- **BL-SI-04:** email the organization runs, or has hosted in its domain, is filtered for spam.
- **BL-CP-03:** backups and processing can continue somewhere else.
- **BL-SC-05:** the system withstands floods of traffic and does not run out of capacity.
- **BL-SC-04:** browser sessions are authentic and mobile code is controlled.
- **BL-SI-03:** software, components and protected health information are checked for tampering.
- **BL-CM-04:** only authorized software runs, used within its licences.
- **BL-IA-05:** users from outside the organization are identified and authenticated.
- **BL-AC-03:** information flows only where it is allowed.
- **BL-SI-05:** applications check their input, fail safely and protect memory.
- **BL-SA-04:** administrators and users have documentation for using the system securely.

What each control maps, and every setting behind it, is in `catalog/crosswalk-0.6.0-notes.md`.
Three requirements the audit had planned here stay planned, because no setting answers them
honestly: ISO 27001 A.5.33 (protection of records, now planned for a records control), HIPAA
164.316(b)(2)(i) (six-year documentation retention, planned for BL-PL-02) and SP 800-53 IA-12
(identity proofing, a judgment extension of BL-IA-05).

SP 800-171 03.05.07 (password management) is now mapped by BL-IA-04 as well as BL-IA-02, and
03.05.01 by BL-IA-03 as well as BL-IA-04, because their settings answer parts of them. Device
lock (SP 800-53 AC-11, SP 800-171 03.01.10) now applies where computers or phones reach the
system (`endpoints.devices`), not where users sign in, since an organization cannot lock its
customers' devices.

**Added — the security settings record.** Most of what these controls ask for is a setting kept
outside the repository: in a cloud console, an identity provider, the code host or a hosting
panel.
- **The catalog:** `catalog/settings.json` lists 109 settings, the requirements each serves,
  when each applies (from discovery's facts, with unknown counting as applying), and the test
  its value must pass. The tests are Baseline's floors: logs 365 days; 10 failed sign-ins in any
  15 minutes (resting on NIST SP 800-63B-4; FedRAMP asks for 3); administrative sessions and
  connections 15 idle minutes; passwords 8 characters with a second factor and 15 where a
  password can be the only factor; inactive accounts 90 days. A maximum of 0 (no lockout, no
  timeout) fails unless the catalog says what 0 means. Where a setting is set in several places,
  the record carries the weakest value. Stricter values an authorization sets are the adopter's
  to apply.
- **The record:** `evidence/security-settings.json`, committed and reviewed within 366 days.
  Every setting names where it is set (a console, an identity provider, a hosting panel or a
  Terraform file), who checked it (a human, by a role the scope file declares), when (within
  366 days) and evidence, which may be a committed file such as the Terraform file itself. A log
  group that holds no security logs can be listed in `log_groups_without_security_logs` as
  `file#address`, with a reason; the attestation covers those reasons and the record's
  `not_applicable` reasons too. `examples/attestation-bound.example.json` shows a bound
  attestation and how to hash the committed record.
- **Two kinds of check, honestly labelled.** Each control has its own deterministic check
  (`chk-log-protection`, `chk-remote-access`, …), titled for what it decides: that the record is
  complete, committed and meets the floors, and, for the boundary and logs, that the committed
  infrastructure code does not contradict it. Whether each setting really is as recorded rests
  on a person's word, so one judgment check, `chk-security-settings-attested`, carries all of
  them, bound to the record (§3.11); every one of these controls lists it and is `mixed`
  (Protocol §3.3, §3.5, §3.9). No setting is decided from the repository alone: a committed file
  shows what is configured, not what is deployed. (A repository-proof path for two settings was
  built and taken out before release; four verification rounds showed it could not be made
  reliable in this form.)
- **Not applicable, narrowly.** Only a setting whose `applies` is conditional, and whose facts
  are not all true, may be declared not applicable, with a reason. A setting every system needs
  can only be missed through a deviation.
- **Infrastructure code is read too,** as committed at HEAD (a tracked symlink is followed to the
  tracked file it names; a file missing from, staged in or edited in the work tree is read as
  committed; a committed file or symlink git cannot read makes the result inconclusive, never a
  pass; a submodule is named as not read).
  Terraform and OpenTofu (HCL and JSON) and CloudFormation JSON security groups, including the
  default security group, open to the internet (a /8 of public IPv4 or a /32 of IPv6 in total,
  however split) on an administrative port fail the boundary check: over TCP, SSH, RDP, FTP and
  FTPS, databases and hosting panels; over UDP, TFTP, SNMP, IPMI, RDP and memcached; a rule for
  every protocol
  whatever its ports; ICMP never; the IPv6 documentation range is not the internet. Log groups
  kept too short fail the log check. Both hold
  whatever the record says (a log group the record lists as holding no security logs is named
  instead). Lightsail, network ACLs, prefix lists, modules, override files, managed Kubernetes
  clusters and servers whose provider may leave ports open are named. A failure names the administrative ports it found.
  Comments and heredocs are blanked (a heredoc never closed is named; CRLF endings are read);
  text inside a string can never
  be read as an attribute; interpolations, including after the `$${` escape, are handled;
  attributes are read at a block's own level, quoted or not, with `=` or `:`, across lines; the
  literal parts of a rule, and the literal entries of an address list, are judged even when
  another part comes from a variable; unquoted labels, arrays and single objects in Terraform
  JSON are read; keys and type names written with escapes are read. Values from variables,
  parameters, intrinsic functions (including `Fn::If`), modules and dynamic blocks, references
  in an ingress list, other providers' firewalls, CloudFormation YAML and vendored code are not
  read, and the result names each place. Files are read from git in bounded chunks; files over
  5 MB are named and not read; reading that does not finish within 60 seconds of the check's
  start fails, and every git call ends before the validator's 120-second limit. If git
  cannot say which files are committed, the work tree is read instead, so an open port still
  fails; otherwise the result is inconclusive, never a pass. A malformed
  record fails, never inconclusive.
- **What the scan is, and is not.** It is a backstop that catches the common ways committed
  infrastructure code contradicts the record. It cannot list every provider's resource types, so
  passing it never shows that nothing is open; the record and its attestation carry that.
- **Report safety:** text from the record is printed without control, separator or
  bidirectional-format characters, and long problem lists are cut short with the verdict first.

**Self-test gate 20** (`tools/selftest_settings.py`): 226 cases and 27 mutations, including the
wiring (every settings control has one wrapper, the attestation, and only mappings its settings
serve), every evasion two independent reviews and six verification reviews found, and the
attestation binding run through the validator.

**The Foundation's own record.** The 22 new controls are exceptions until the Foundation records
its settings. Several will stay exceptions after that, because they are real gaps:
- GitHub keeps an organization's audit log for 180 days, short of 365.
- GitHub accepts passwords from eight characters, short of fifteen while two-factor sign-in is
  off (F-001).
- Sign-in is not replay-resistant until two-factor sign-in is on (finding F-001).

## [0.12.0] — 2026-12-24

**Validator 0.11.0, discovery 0.1.1.** Protocol 0.4.0 and crosswalk 0.5.0 are unchanged. These
are follow-ups from 0.11.0's first runs. Adopters should re-run, and in CI should fetch the full
history (`fetch-depth: 0`).

**Checks use what discovery finds.** The validator now runs discovery before the checks and
passes its findings to them as a file named in `BASELINE_DISCOVERY`. The file is removed when the
run ends normally, on an error, on Ctrl-C, or on SIGTERM or SIGHUP. The first check to use it is `chk-ai-inventory-present`. Before, it looked only for
AI client libraries in the code, so AI agents writing the code from outside it went unseen and
the check was inconclusive. Now:
- **No inventory and AI found:** if discovery has found AI agents at work or AI in the product,
  and no inventory is tracked, the check fails and cites where discovery found them.
- **Findings unreadable:** the check stays inconclusive and says that discovery's findings could
  not be read.
- **Only data for AI found:** a system where the only AI is data prepared for a model still
  leaves the check inconclusive. There is no product AI or agent to inventory, and the AI
  frameworks still apply through `ai.in_use`.

**Discovery skips vendored code.** Code under `vendor/`, `node_modules/` and `third_party/` is
skipped and counted, as the check scripts that look for AI and configuration already skip it.
An AGENTS.md or an SDK's API host inside a vendored module says nothing about the system itself.
If a system keeps its own code in such a folder, the scope file can name it in the new
`discovery_include`, and the report lists it.

**Missing history is recorded.** A shallow clone hides most of the history, and with it the
commits AI agents made. The record now says when that happened and the report adds a note. The
same applies when no history can be read at all, or when the files are not yet committed. The
Foundation's deploy now checks out the full history. A new deploy gate fails any workflow that
runs the validator on a shallow clone. ADOPTING.md's CI recipe now says why discovery needs the
full history too.

**General requirements that only AI controls map.** Seventeen general requirements were mapped
only through AI controls, and a system without AI scopes those out. Each now names the general
control planned to take it, in `general_plan` (see `catalog/coverage-notes.md`). The report
shows that plan instead of asking the system to revisit its AI scoping. Requirements the system
itself scopes out are listed apart from these, as its own choice.

`tools/coverage.py` now fails when:
- such a requirement has no general plan, including SOC 2's optional criteria;
- a plan names an AI control, something that is not a Baseline control id, a control that does
  not exist, or an existing control as new;
- a general plan sits on a requirement nothing decides.

SP 800-53 CM-4 and SP 800-171 03.04.04 (impact analyses) are planned to extend BL-CM-02 with a
judgment check. A required review alone does not show that a change's security impact was
analysed.

**Self-test:** gate 19 has 147 cases and 19 mutations, and the deploy gate has 45 checks.

**The Foundation's own record.** BL-AI-01 now fails: discovery found the agent commits, and no
AI inventory exists yet. That adds one exception, with its finding.

## [0.11.0] — 2026-12-24

**Protocol 0.4.0, validator 0.10.0.** The crosswalk's mappings are unchanged (0.5.0; only its
`protocol_version` moves). Every run now starts by reading the system to see what is in use,
works out which framework requirements apply to it, and lists every one of them from the first
run. Adopters should re-run: §4a of the report is new, and it asks questions only you can
answer.

**Added — discovery (`catalog/discovery.json`, `tools/discover.py`).** 32 facts about a system.
Each fact is either:
- detected from the files git tracks (as they are in the working copy), from package
  manifests (npm, PyPI including `requirements/` folders, Go, Ruby, Maven, Gradle including
  version catalogs, NuGet, Composer, Cargo, Dart, Elixir, Swift), from git history (bot and
  vendor identities only, so a person called Claude or Devin is not an agent), or from the
  scope file;
- derived from other facts; or
- answered by a person in the scope file's new `facts`, with a reason.

Weak signals, such as a JWT library for sign-in or a general ML library for AI, are *hints*:
shown beside the question, never decisive. Nothing found means unknown, never false.
Every detection cites the path and line, or the commit, never the text it matched.

Discovery protects itself against a hostile repository:
- It skips symbolic links, submodules, binaries, files over 2 MB and odd file names, and
  manifests it cannot parse, and counts each kind.
- A folder with no tracked files is read whole, and the record says so.
- It matches path patterns without backtracking, so a hostile exclusion pattern cannot stall
  it.
- It executes no file from the target, and runs git there with the file-system monitor off.
- It does not count a copy of the toolkit's own discovery files as evidence, from this or any
  other Baseline version. The check scripts that scan for AI libraries and data stores now
  skip those copies too.

**Added — applicability (`catalog/applicability.json`, `tools/applicability.py`).** One rule
decides each of 603 requirements, from the facts. That is every requirement the list counts
(for SP 800-53, the moderate baseline's base controls) plus SOC 2's optional categories. A
whole framework can turn on a fact: HIPAA on electronic protected health information, and ISO
42001 and the AI RMF on AI being part of the system or of how it is built or run. SP 800-53,
SP 800-171, ISO 27001 and SOC 2's common criteria are reported for every system as references,
and the report says so.

Each requirement comes out in one of five states:
- checked;
- scoped out (it applies, but every control that would test it is declared not applicable;
  it is never counted as checked);
- no check yet, naming the planned control;
- not applicable, with the rule's reason;
- waiting on a question.

A question is asked when its answer, with every fact that follows from it worked out again,
changes at least one requirement, and it lists those requirements. `ai.in_use` is asked
through its sources, and a question about a framework's details waits until whether the
framework applies is answered. Every requirement that waits on a fact has a question that can
settle it; the self-test checks this. The record also lists:
- controls declared not applicable although a fact that is true brings in a requirement only
  they test;
- requirements that newly apply, no longer apply, or are no longer listed since the previous
  record;
- every answer that contradicts a detection or a derivation;
- every per-requirement override (new `requirement_overrides`, with a reason).

`tools/applicability.py --check` fails when a requirement has no rule, a rule decides nothing
or names an unknown fact, an expression is malformed, or a detector cannot compile.

**Protocol 0.4.0, §3.10 and conformance item 19.** An implementation must:
- work out from the system's facts which requirements apply;
- never treat an unknown fact as false;
- cite where each detected fact was found, without copying it;
- list every requirement that applies, and say whether it is tested, scoped out or not yet
  tested;
- report a scoped-out control that a true fact contradicts;
- show every contradicting answer and every override, with its reason.

**Validator 0.10.0.** Writes `applicability` into the artifact and §4a into the report. §4
notes any framework that does not apply. Text from the scope file and the target is escaped,
so it cannot inject HTML or Markdown into the report. If applicability cannot be worked out,
the record says it does not conform to §3.10, and the validator exits non-zero unless run with
`--fail-on never`. The scope schema gains `facts`, `requirement_overrides` and
`discovery_exclude`; the artifact schema gains `applicability`. OSCAL output does not carry
applicability yet.

**Self-test gate 19** (`tools/selftest_discovery.py`): 127 cases. They cover:
- every detector and manifest format;
- hostile targets: links, binaries, large files, deep nesting, a byte-order mark, odd file
  names, a stalling pattern, a fake credential on a matched line, a vendored catalog from this version or another;
- people named like agents;
- answers and overrides without reasons, and answers that contradict a derivation;
- three-valued logic and rule precedence;
- scoped-out requirements and conflicts;
- changes since the previous record;
- report escaping;
- that no requirement waits on a question nobody is asked.

18 mutations, each removing a guard, are all caught. Two independent reviews of the first
draft, and a third of the fixes, found the problems these cases now hold fixed.

**The Foundation's own record.** Discovery finds that AI agents write the Foundation's code,
so ISO 42001 and the AI RMF apply. The maintainer answered the Foundation's 20 questions (in
`baseline-scope.json` → `facts`) and brought BL-AI-01 (AI inventory) and BL-AI-06 (AI
suppliers) into scope. Their not-applicable claims said no agent was in scope and no AI
service was a supplier, and both were wrong. BL-AI-01 is not tested yet: its check looks for AI
client libraries in the code, and the agents work from outside it, so it cannot tell. A later
release lets it use discovery's finding. BL-AI-06 waits on the maintainer's attestation. BL-AI-02, 04, 05, 08 and 10 stay scoped out
and are flagged in §4a.3, until a later release decides how agent-only use is tested. Some
general requirements (800-53 SA-9, SI-12, CM-4 and others) are mapped only through BL-AI
controls. They show as scoped out until later releases map them to their general controls.

## [0.10.0] — 2026-12-24

**Crosswalk 0.5.0, validator 0.9.0.** Protocol 0.3.0 is unchanged. Baseline now knows every
requirement in the seven frameworks it maps, and checks that it does. This release also
ships the first three controls from that audit. Adopters should re-run: three controls are
new, and BL-CA-02 fails on a first run until a previous record is committed.

**Added — every framework requirement, and where it stands.** `catalog/requirements.json`
lists every requirement in SP 800-53 r5 (from NIST's OSCAL catalog and moderate baseline),
SP 800-171 r3 (from NIST's OSCAL catalog), ISO/IEC 27001 and 42001 Annex A, the SOC 2
criteria, the HIPAA Security Rule and the AI RMF. Each one not yet mapped has a planned home:
the control meant to take it, and whether that control can check it by script, needs a
person's answer, or is organizational. `tools/coverage.py` writes `catalog/coverage.json`.
The self-test fails when:
- a mapping points at a requirement that does not exist or was withdrawn (it names what
  replaced it, from NIST's catalogs);
- a requirement has no mapping and no plan, or is mapped but still carries a plan;
- a requirement is planned for a control that now exists but does not map it;
- a framework's list, its counted requirements or its withdrawn ones do not match the
  numbers its source has, pinned in the tool, so a deleted requirement or a changed flag is
  caught.

Coverage at this release, of the requirements counted:

| Framework | Mapped |
|---|---|
| SP 800-53 moderate | 57 of 177 |
| SP 800-171 r3 | 27 of 97 |
| ISO 27001 | 31 of 93 |
| SOC 2 common criteria | 20 of 33 |
| HIPAA (incl. §164.314) | 20 of 65 |
| ISO 42001 | 20 of 38 |
| AI RMF | 22 of 72 |

How it is counted, and what is still to verify: `catalog/coverage-notes.md`.

**Fixed — a mapping to a withdrawn requirement.** BL-SC-02 mapped SP 800-171 r3 03.13.16,
which r3 withdrew into 03.13.08. It now maps 03.13.08, and also 03.13.11. The new coverage
check found it.

**Added — three controls that read the organization's own record:**
- **BL-PL-02, a policy and procedures cover every control family**
  (`chk-policy-coverage`). It reads `evidence/policy-index.json`. Each of the 18 families in
  SP 800-53's moderate baseline either has committed documents, approved by a human in a
  scope-file role within the review cycle (12 months by default), or has a written reason it
  does not apply. Maps AC-1 to SR-1, 800-171 03.15.01 and HIPAA 164.316(b)(2)(ii) and
  (iii).
- **BL-PL-03, the system security plan states every control**
  (`chk-security-plan-complete`). It reads the scope file as the plan: boundary,
  categorization, components and roles, and a statement with an owner or a reason for every
  control in the crosswalk. Maps PL-2, PL-10, PL-11 and 800-171 03.15.02.
- **BL-CA-02, the system is assessed and open findings are tracked to closure.**
  `chk-assessment-current` reads the previous record. It must be a validator's record,
  committed in the repository and unchanged, made from a commit that is an ancestor of HEAD,
  and no more than 92 days old. It must hold an open finding for every exception it shows.
  Every open finding must be owned and dated, due within a year of opening, and not past due
  without an unexpired, accepted deviation. It cannot tell a hand-edited, committed record
  from the validator's: history shows who committed it, and the Certified tier, run by an
  independent party, rules it out.
  `chk-independent-review` (judgment) asks whether anyone independent of the work has
  reviewed the system in the last year; an AI agent's review does not count. Maps CA-2,
  CA-2(1), CA-5, 800-171 03.12.01 and 03.12.02, ISO 27001 A.5.35 and A.5.36, SOC 2 CC4.2,
  and HIPAA 164.308(a)(8).

Mapping notes: `catalog/crosswalk-0.5.0-notes.md`. ADOPTING §4 and `evidence/README.md`
cover the new files.

**Changed — validator 0.9.0.**
- It tells check scripts what the run is working from: `BASELINE_SCOPE` (the path given,
  even if missing, so a mistyped `--scope` fails instead of falling back to another file),
  `BASELINE_CROSSWALK`, `BASELINE_SUBJECT` and `BASELINE_PREVIOUS_ARTIFACT`.
- It strips the runner's absolute paths (the target, the toolkit, the home folder) from
  check output, only where it stands as a whole path (never inside a longer name or a URL),
  before it enters the record, and records the previous record's path relative
  to the target, so a published record never carries the machine's directory layout. Until
  now an absolute `--previous` or `--out` was recorded as given.

**Fixed — evidence checks in a subfolder.** A cited file changed since its commit could pass
when the target was a subfolder of the repository, in this release's checks and in 0.9.0's
security event register. Paths are now compared from the top of the repository. A
repository with nothing committed now fails instead of being left undecided. This
release's checks also compare a cited file's contents with the committed copy, so git's
skip-worktree and assume-unchanged flags cannot hide an edit.

**Changed — the Foundation's CI assesses itself as the record it publishes:** the same
subject, the published record as `--previous`, and full history.

Self-test gate 18: 96 cases and 13 mutations over the three checks, the coverage tool and the
validator's new context, including every case two independent reviews found. Gate 17 gains
the subfolder cases.

**The Foundation's own record:**
- BL-PL-02 is partial. Two families have a policy (incident response and development, both
  with gaps the statement names) and four are scoped out; the other twelve are listed by the
  check, as the policies still to write.
- BL-PL-03 is implemented.
- BL-CA-02 is partial: assessed on every change, but nobody independent of the work has
  reviewed it.

## [0.9.0] — 2026-12-24

**Protocol 0.3.0, crosswalk 0.4.0, validator 0.8.0.** One new control, BL-IR-02, and a new
Protocol rule on what an AI agent may and may not decide. Adopters should re-run: BL-IR-02
is new in every record.

**Added — BL-IR-02, security events are assessed and closed only with evidence.** BL-IR-01
asks that an incident process exists and was exercised; BL-AU-02 that logs are reviewed;
BL-SI-01 that findings meet a deadline. None asked that each security event be assessed
and then closed on evidence, so a record could pass all three while real events sat open
or were closed with nothing behind them. An adopter found the gap, together with a question
no control answered: who closes an event an AI agent caused, when the organization has one
human? Two checks:

- `chk-security-event-register` (deterministic) reads `evidence/security-events.json`. Every
  event is assessed within 72 hours of detection by a human in one of the register's
  accountable roles, with a severity and a decision on whether it is an incident; is open
  within a due date (no more than a year out), or closed by a human in one of those roles
  with the actions taken, the evidence (files committed in the repository, or https links
  to a real host) and what the evidence shows. Malformed input fails, never inconclusive,
  so an attestation cannot stand in for a broken register; without git the register is
  still judged, and only a cited file that cannot be confirmed as committed leaves it
  inconclusive. An empty register passes, as a statement that
  nothing happened; `reviewed_at` must be no more than 31 days old. The roles are the
  organization's own statement: the check can tell a human was recorded, not that the
  human is real.
- `chk-event-closure-evidence` (judgment) asks whether every event was recorded and whether
  each closure's evidence really showed it resolved: what a script cannot see.

Mapped to SP 800-53 IR-4, IR-5; SP 800-171 03.06.01, 03.06.02; ISO/IEC 27001 A.5.25,
A.5.26; SOC 2 CC7.3, CC7.4; HIPAA 164.308(a)(6)(ii); NIST AI RMF MANAGE 4.3. How and why:
`catalog/crosswalk-0.4.0-notes.md`.

**Added — Protocol §3.9, decisions an AI agent may not make,** and conformance clause 18.
An agent may draft an attestation, an event assessment or a closure, and a second agent may
review it; a human decides. Evidence that records who decided says whether it was a human,
and the register check fails where it records anyone else. An attestation may now carry
`attester_kind`; the validator records one that says anything but `human` as inconclusive,
and the record shows the kind, or that it was not stated (free text cannot be read for it).
Where nobody independent of the work can decide, as in a one-person organization, the
record says so instead of implying a separation that does not exist. ADOPTING §4 has a new section on this, and
`evidence/README.md` documents the register with a worked example.

**Changed — the Foundation's policies say where events go.** SECURITY.md gains "How security
events are recorded and closed": the register's location, assessment within 72 hours,
closure only with evidence, the maintainer as the only closer and never the AI agent, and
where the logs events are investigated from are kept. AI-USE.md is version 1.2, adding that
the agent never assesses or closes a security event. The attestations citing them
(`chk-ai-acceptable-use`, `chk-policy-approved`) are renewed, with the earlier answers kept
under `attestations/superseded/`. The judgment check asks adopters the same: does your
policy say where events are recorded and who may close them?

Self-test gate 17: 97 cases, including every way two independent reviews found to make
the register check pass when it should not, and 20 mutations, each removing one guard and
proving a case notices.

**The Foundation's own record.** Its register is begun, with two events reconstructed from
the commit history: the maintainer's personal details in published files (closed
2026-12-14) and the same details in older commits (open; rewriting published history is the
maintainer's decision). BL-IR-02 is stated as partially implemented, and
`chk-event-closure-evidence` is answered **no**: events were handled but not recorded as
they happened.

Also since 0.8.2:

- **Restore from backup (BL-CP-01).** `tools/restore-rehearsal.sh` takes an off-GitHub
  backup of the published repository (one git bundle of `main` and every tag on GitHub,
  made from a fresh mirror so nothing local enters it) and restores the site from it with
  no network: it verifies the bundle, clones it, checks its integrity, builds the site,
  runs the deploy preflight, prints the site's digest and writes a random restore marker.
  A manual workflow, `restore check`, rebuilds the same commit from GitHub and requires
  the same digest, requires the marker at the restored copy and not on the live site,
  and verifies the copy (redirects refused) and the live site byte for byte.
  `verify-deployment.py` gains `--no-redirects`. Self-test gate 16 holds the procedure.
  DEPLOY.md has it under "Restoring from backup". Nothing published on the site changes.
- **Site certificate.** The site's certificate now covers `www.thebaselinefoundation.org`
  as well as the bare domain, and renews itself (Let's Encrypt, via acme.sh in the hosting
  account). The daily live site check now also fails, and opens an issue, if either
  address's certificate is rejected or has fewer than 21 days left
  (`tools/check-certificates.py`). DEPLOY.md, "Certificate", says how it works.
- **The Foundation's own record.** The restore was rehearsed on 2026-12-23 and passed
  (`evidence/restore-test-2026-12-23.md`); the maintainer re-attested
  `chk-restore-test-evidence` "yes", with the earlier "no" kept under
  `attestations/superseded/`. BL-CP-01 and BL-SA-01 are now stated as implemented.

## [0.8.2] — 2026-12-22

**Validator 0.7.2.** Two check scripts fixed, and the Foundation's own code is now
analysed (BL-SA-01) with the machinery to show its automated controls still run
(BL-CA-01). Protocol 0.2.1 and crosswalk 0.3.0 are unchanged.

Fixed, both found by ShellCheck on its first run over the tooling:

- **`chk-branch-protection` could never pass.** It piped the API's answer into a Python
  script whose own program came from a heredoc, so the answer was lost; Python crashed on
  the empty input, and the crash's exit 1 read as FAIL, whatever the branch settings were.
  The settings now go in through the environment, and any error in reading them is
  inconclusive. A branch that requires an approving review now passes.
- **`chk-tls-minimum-version` could pass a server that accepts TLS 1.1.** It piped
  openssl's output into `grep -q` under `pipefail`. grep stops at its first match, the
  writer can then die of SIGPIPE, and the pipeline reports failure for a line that was
  found: a completed TLS 1.1 handshake could read as refused, and a reachable server as
  unreachable. Output is now captured first and searched whole.

Self-test gate 15 holds both, with stand-in `gh` and `openssl`.

Also:

- **Code analysis (BL-SA-01).** `tools/code_analysis.py` runs Bandit over every tracked
  Python file and ShellCheck over every tracked shell script, and writes every finding to
  `evidence/code-analysis.sarif.json`. Accepted findings stay in the log, marked
  suppressed with their reason from `tools/code-analysis-triage.json`; each entry states
  how many findings it was reviewed for, so a new finding cannot slip in under an old
  reason. Nothing can be hidden at the source or in the settings: Bandit ignores
  `# nosec`; a ShellCheck disable directive in any spelling, a second `.shellcheckrc`,
  any setting in `.bandit`, or any setting in `.shellcheckrc` but `disable=SC1091` (a
  note that a sourced file was not opened) fails the run. A Dependabot update to an
  analyser fails the check until the log is regenerated with the new version. A new workflow, `code analysis`, runs on every pull request, every change to
  main and weekly, and fails unless the committed log matches a fresh run in full (every
  result's file, line, rule, level, message and triage, plus a hash of the analyser
  settings), with no date in the future. The log is regenerated with each release.
  Not analysed: the Python inside heredocs in the shell check scripts, and the workflow
  files. The analysers are pinned by hash in `tools/requirements-analysis.txt`, and
  Dependabot watches them. From Bandit's findings: `verify-deployment.py` now fetches only
  https addresses (plain http only to the machine it runs on, for the self-test),
  redirects included, and two error handlers that caught every exception now catch only
  what they expect.
- **Heartbeats (BL-CA-01).** `tools/heartbeats.py` reads each automated control's last
  successful run of main's own code (a schedule, a push, a manual run or Dependabot's;
  not a pull request) from GitHub's run history and writes
  `evidence/control-heartbeats.json`. A daily `heartbeat watch` workflow runs it and then
  `chk-control-heartbeats`: a control GitHub has disabled fails the watch the next day,
  and one that has stopped succeeding fails it once its last success is more than twice
  its interval old (two days for a daily control, fourteen for a weekly one). A failed
  watch opens an issue. A daily `live site check` confirms the published site still
  matches main byte for byte, retrying once after fifteen minutes in case a deploy was
  under way, and opens an issue if it does not. The self-test now also runs weekly, so
  each control has a schedule to be late against. GitHub disables scheduled workflows
  after 60 days without repository activity, the watch included, and the watch cannot
  report its own disabling; the record committed with each release lists every control.
  That record is first committed once these workflows have run on main.

## [0.8.1] — 2026-12-20

**Protocol 0.2.1 and validator 0.7.1.** Fixes for three problems an adopter reported in
0.7.5, and two more found while fixing them. No controls or mappings change, and crosswalk
0.3.0 is unchanged apart from naming Protocol 0.2.1. The two secret checks change: they
let hash fingerprints through, and they declare a findings format. An independent review
of the first draft found that the new deviation matching could still be bypassed (most
seriously, findings cut from the stored output were never judged); that draft was
reworked before release, and what follows describes the released behaviour.

Fixed:

- **A deviation covered more than it named.** A valid deviation for a check covered every
  finding of that check, so a new file tripping a check that already had a deviation for
  another file was reported as "exception — deviation accepted", with nothing to show the
  new finding was outside it. Checks that list findings as `path:line: what` now declare
  it (`evidence.findings_format: "path:line"`; today `chk-no-secrets-in-repo` and
  `chk-ai-keys-not-in-source`). For them every finding, taken from the check's complete
  output rather than the 4000 characters kept in the record, is matched against the
  deviation's `paths` and `matches`:
  - a path is a file, a folder ending in `/`, or a pattern with at least one literal
    folder or file name; `*` and `?` stay within one folder level, `**` spans levels;
  - a match is an exact `path:line` reference;
  - the control is an accepted deviation only when every finding is covered; otherwise it
    is a plain exception. Report §5.1 lists up to 50 covered and 50 uncovered findings
    per check, and the artifact records all of them under the check's
    `deviation_coverage`. A finding whose file name cannot be read back unambiguously
    (one holding a line break or its own `:12: `) is never covered.
  A deviation whose path names nothing in particular (`*`, `**/*`, `[a-z]*`), uses `..` or
  an absolute path, gives `paths` or `matches` as anything but a list of strings, or uses
  free-text matches on a path:line check is reported as incomplete and not applied. Paths
  that match no tracked file are listed in the report. For checks without a findings
  format, and for attested answers (including one given where a test could not run), a
  deviation still covers the result as a whole, as before. A folder path covers what is
  inside it, not a file of the same name. Protocol §6.14 states all this, and its "known limitation" note is narrowed to
  those checks.
- **A hash fingerprint was reported as a credential.** A value such as `'805309a500/108'`
  (8 to 12 hex characters in one case mixing letters and digits, or 10 to 12 digits, then
  a slash and a length of up to four digits), used to confirm a secret is set without storing it, no longer fails
  `chk-no-secrets-in-repo` or `chk-ai-keys-not-in-source`. Longer hex values, mixed case,
  or anything after the length still fail. A password of exactly that shape would also
  pass; ADOPTING §8b says so.
- **Two deviations declared by one person on one day broke the OSCAL package.** Their
  risk-log entries got the same UUID, so trestle's workspace validation failed for the
  assessment results and the POA&M. The UUID is now seeded with the finding, the
  deviation's position, check, paths, matches, type, dates and justification. Every
  deviation behind a finding gets its own risk-log entry, where only the first was
  recorded before.
- **A check shared by two failing controls repeated its POA&M observation.** Since 0.8.0
  `chk-ai-keys-not-in-source` serves both BL-IA-02 and BL-AI-03; when it failed, the POA&M
  listed its observation twice under one UUID. It is now listed once, and both risks point
  to it.

- **A secret check that crashed read as a fail.** If git stopped while the scan was
  writing to it, Python's broken-pipe error ended the script with exit 1, which means FAIL.
  Any error in the scan is now inconclusive. Found by the self-test while preparing 0.8.1;
  it had shown up only intermittently.

For adopters: a control that was "deviation accepted" can become a plain exception if a
secret check finds something outside the deviation's paths, or if the deviation uses a
pattern or free-text match that is no longer accepted. That is the fix working: either the
finding is real, or the deviation should name it.

## [0.8.0] — 2026-12-20

**Protocol 0.2.0 and crosswalk 0.3.0.** Two new controls an adopter asked for, one
freshness rule for automated evidence, and attestation fields that let the validator check
what the Protocol already required. Results can move: read "For adopters" below. Two
independent reviews of the drafts found two blockers and over twenty other problems; all
are fixed, and the ones that changed behaviour are described here.

Added — controls (crosswalk 0.3.0, 28 controls):

- **BL-SA-01 First-party code is analysed for security flaws**, with
  `chk-code-analysis`. An analyser is configured: Semgrep, CodeQL, Bandit, gosec or
  SonarQube by a config file at the repository root, or Semgrep, CodeQL, Bandit, gosec,
  Snyk Code, SonarQube, Brakeman, njsscan, Psalm or PHPStan invoked in a CI workflow
  (comment lines, step names and echo lines do not count; for GitHub's CodeQL "default
  setup", which leaves no file, commit `.github/codeql/codeql-config.yml`). Its results are committed at `evidence/code-analysis.sarif.json` as
  a SARIF 2.1.0 log no more than 30 days old, in which every run names its tool, has a
  results array and does not record failed execution, and every suppressed finding gives a
  justification (a rejected suppression leaves the finding open). Open findings do not
  fail it: fixing them is BL-SI-01. Maps to SP 800-53 SA-11 and SA-11(1), ISO/IEC 27001
  A.8.28 and A.8.29, SOC 2 CC8.1 and HIPAA 164.308(a)(8). No SP 800-171 r3 mapping: r3
  marks SA-11 "not directly related to protecting CUI".
- **BL-CA-01 Automated security controls show they are still running**, with
  `chk-control-heartbeats`: `evidence/control-heartbeats.json` lists automated controls
  with their interval and last success, and every job listed succeeded within twice its
  interval. It can test only the jobs listed; whether the list is complete is the
  organization's statement. Maps to SP 800-53 CA-7, SP 800-171 r3 03.12.03, SOC 2 CC4.1
  and HIPAA 164.308(a)(8). The draft also mapped SI-6, AU-5, 03.03.04 and ISO A.8.16; the
  review showed the check proves less than those require, and they were removed.
- BL-IA-02 now lists `chk-ai-keys-not-in-source`, which already declared it.
- **How each mapping was chosen**, including the candidates not used, is published in
  `catalog/crosswalk-0.3.0-notes.md`. Both new controls map to HIPAA 164.308(a)(8) by the
  same rule as BL-CM-01 and BL-CM-02 (technical evaluation); it is a loose fit, and other
  controls in the crosswalk follow other HIPAA mappings. The crosswalk is still `seed` and
  needs an assessor's review.

Added — Protocol 0.2.0:

- **§3.7 Evidence freshness.** A check whose pass rests on an evidence file declares its
  path and maximum age. The validator never uses the file's modification time. A
  committed, unchanged file is dated by the earliest of a date inside it and its last
  commit's author and committer dates (a date later than the commit that wrote it cannot
  be honest, and a rebase resets the committer date); a file reached through a link is
  dated by its target; in a shallow clone, whose one commit says nothing about when the
  file changed, and for an uncommitted file, only a date inside it counts. A SARIF log is
  dated by its oldest run. Dates are compared in UTC, and git's replace refs are ignored. A
  pass on stale, future-dated or undatable evidence is `inconclusive`, and an attestation
  may not then stand in for the test (it can for a test that could not run at all). **This fixes a false pass:** `chk-dependency-scan` judged its 30-day
  limit by modification time, which a fresh clone sets to now, so any clone passed. The
  draft of this fix still passed in shallow clones (the CI default); the review caught it.
  Dates are also read from Trivy's `CreatedAt`, Grype's `descriptor.timestamp` and a SARIF
  run's end or start time.
- **§3.6 made checkable.** An attestation shown by role says so in `attester_shown_as:
  "role"` and gives its `signatory_record`; without one it is `inconclusive`.
- **§3.8 Replaced attestations.** A `supersedes` block records the earlier date and answer,
  where the old file is kept (`attestations/superseded/`) and why. The report lists every
  declared replacement, including one in an attestation kept only as a fallback for a test
  that passed, flags a malformed block and a kept copy that is not there;
  `tools/baseline-diff.py` names every changed yes/no answer and flags one whose block does
  not name the answer and date it replaced. The Foundation's own `chk-iac-present` changed
  from no to yes on 2026-12-12 without saying so; it now does, the original is kept, and
  the record lists it.
- **§6.18 Findings keep their first-opened date.** Each regeneration used to restart every
  remediation clock. The validator reads the previous artifact for the same subject
  (`--previous`, default the `--out` file), keeps the date for a finding still open, refuses
  a date after the run or after the previous run, and records in the artifact and report
  which previous record it used, with its hash, or that it used none. The Foundation's
  findings are restored to the dates they were first recorded (2026-12-11; 2026-12-12 for
  BL-CM-02), taken by hand from the record's git history because the record's subject name
  changed on 2026-12-12. The hand-restored previous record is published beside the record
  as `registry/blr-baseline-foundation/finding-dates-restored-2026-12-20.json`, so the
  dates can be checked; their due dates are back to 2027-01-10 to 2027-03-11.

Changed: validator 0.7.0. `examples/` regenerated with it (the example artifact, report and
OSCAL package; the CI check that examples match the crosswalk version caught that they had
not been). ADOPTING's CI recipe fetches full history and passes the last
published artifact as `--previous`, and says why. `evidence/README.md` documents the three
evidence files, how they are dated, and to scrub exports (the secret checks do not search
`evidence/`). Self-test gate 14: every case named in the reviews. Smaller fixes: "eight frameworks" corrected to
seven (the eighth source is the SCF, which is a basis, not a mapped framework); ADOPTING no
longer says exit 3 means not applicable; the site footer says the 2026-12-11 date is when the
upstream standards were verified.

For adopters:

- **Two new controls apply to most systems.** Without an analyser and its SARIF results, or
  without a heartbeat record, they fail. Scope one out in `baseline-scope.json`, with a
  reason, only if it truly does not apply.
- **Evidence files need a date inside them, or full history** (for SARIF, keep the
  analyser's invocation times). `chk-dependency-scan` (and
  the new checks) are `inconclusive` if the report is stale, or carries no date and was
  last committed more than the limit ago, or carries no date in a shallow clone.
- **Attestations shown by role should carry the two new fields.** One that declares `role`
  without a `signatory_record` is inconclusive; one without the fields is read as naming
  the attester, which the validator cannot check.
- **Pass your last published artifact as `--previous`**, or open findings restart.
- Re-run, then compare with `tools/baseline-diff.py`.

The Foundation's own record: 28 controls, 10 satisfied, 8 exceptions (BL-SA-01 and
BL-CA-01 are new, both not yet implemented and stated as such), 0 deviations, 8 not
applicable, 2 not tested.

## [0.7.5] — 2026-12-20

**A patch from the first production adopter's feedback.** An adopter ran 0.7.4 against its
production application and reported two false alarms from the secret check, and asked for
a note for teams whose servers are built by scripts. This release fixes both, and four
tooling items the 0.7.4 reviews had deferred. No change to the Protocol, the crosswalk or
what any control requires. Two independent reviews of the drafts found ten things wrong,
including three new false findings in the Foundation's own record and real credentials the
first draft of the web-page fix stopped finding; they are fixed here and described below.

Fixed:

- **The secret checks flagged a detection pattern as a credential.** A scanner's own rule,
  such as `'github token' => '/gh[pousr]_[A-Za-z0-9]{30,}/'`, was read as a token. A value
  is now excused as a pattern only when both hold: it contains pattern syntax (two
  different constructs such as a character class, `\d`, a count like `{30,}`, `(?:` or
  `.*`, or one of them in a value wrapped in `/…/`, `#…#` or `~…~`), and what is left once
  that syntax is removed does not itself look like a credential (its letters and digits
  run together are fewer than eight, or do not mix the two). The first draft had only the
  first test, and excused passwords that merely contain pattern syntax, such as
  `C0rrect.Horse.+B4ttery[xyz]`. Patterns with long literal parts can still be flagged; a
  deviation covers those.
- **The secret checks flagged JavaScript inside a web page.** `const token = ++counter;`
  in an `.html` file was read as a token. In `.html`, `.htm` and `.xhtml` files each line is
  now split into markup and script, and only JavaScript inside an open `<script>` element
  is code (where only quoted values count). Everything else is markup, where unquoted values
  still count: comments, `<style>` and `<textarea>` content, a self-closing `<script/>`, a
  script whose `type` is not JavaScript (JSON, templates, plain text), an open tag not
  complete on one line, `<script` inside an attribute value or after other text, and
  everything after a script on the same line. Errors go towards markup: a multi-line
  `<script` open tag is read as markup, so its JavaScript can still raise the old false
  alarm. Drafts of this fix read several of those cases as code and missed real values
  there that 0.7.4 found; each is now a self-test case.
- **The report said nothing else was excluded from source scanning, and something was.**
  The secret checks also skip the top-level `attestations/` and `evidence/` folders and
  files ending `.lock`, `.sum`, `.min.js` and `.map`. §1 of every report now lists those
  rule-based skips beside the declared output paths, read from the scanner itself so the
  two cannot drift (Protocol §6.17).
- **A search that failed read as "nothing found" in nine other checks.** They ran
  `grep … 2>/dev/null || true`, so a file grep could not read was silently skipped, and an
  unquoted file list split `my app.py` into `my` and `app.py`. They now search through one
  helper, `baseline_search` in `tools/checks/_lib.sh`, which passes each file name whole,
  searches in batches so a large repository does not exceed the command-line limit, and
  makes the check **inconclusive** when grep fails. A tracked file missing from the work
  tree (deleted but not committed, or a broken symlink) is searched as staged in git's
  index, as the secret checks do; 0.7.4 skipped it silently. File lists are read with
  non-ASCII names unescaped: git's default turned `café.yaml` into a name that matched no
  file, so it was skipped too (in every check that reads a file list, also in 0.7.4). Where a search only lists
  things for the reader (`chk-authorization-enforced`'s denial rules), the result stands and
  the output says the list could not be made. `chk-ai-inventory-present` and
  `chk-model-registry-versioned` also read their inventory and registry whole, and are
  inconclusive, not failed, when one cannot be read (the latter no longer needs bash 4,
  which macOS does not ship). `chk-prompts-version-controlled` is
  inconclusive when `ai-inventory.json` cannot be read.

Added:

- **ADOPTING.md: when your infrastructure is built by scripts.** The three infrastructure
  checks read only declarative files. With none, they are inconclusive; with some (a
  Dockerfile, a deploying workflow) they can pass on those alone while the scripts go
  unread. The note says what evidence to give in either case: an implementation statement
  with an attestation, or a dated export of the deployed state under `evidence/`.
- **`release` in `.well-known/baseline.json`**, so tooling can see the published release
  without reading `/VERSION`. The self-test now checks that it, the validator version and
  `last_verified` agree with `VERSION`, the validator and `catalog/upstream.json`.
  (`last_verified` is the date the upstream standards were last checked, monthly. It was
  not stale, as an earlier note supposed: the next check is due by 2027-01-11.)
- **Self-test gate 13** runs eleven cases across eight of those checks, with spaces (and
  in one case non-ASCII letters) in every file name: once normally, and once with a grep that fails whenever it reads a file. The
  second run must be inconclusive (or, for a listing, keep its answer and say so). The
  gate also requires that this repository's own files do not look like AI client code: the
  first draft of the gate wrote an AI client call into the self-test, and three AI checks
  on the Foundation's own record turned from inconclusive to failed. Its fixtures are now
  assembled at run time. (`chk-guardrail-logging-configured` is not in the gate: it is
  inconclusive on the gate's test repositories either way. It uses the same helper.) It
  also checks that a file deleted from the work tree is still searched, and that this
  repository's own files pass its own secret checks: a draft of this release put a
  JavaScript line in the self-test that the secret check read as a token.
- **Gate 12 gains 25 cases** (patterns, passwords that contain pattern syntax, and each web
  page case above). The secret-scanner mutations rise from 37 to 58: all 37 kept, 21 added.
  (A draft of this release dropped five of the existing ones by accident; the second review
  caught it.)
- **GitHub Releases are published by a workflow** (`.github/workflows/release.yml`) after a
  successful deploy, with notes from `.github/releases/vX.Y.Z.md`.

Results can move for adopters. Two false alarms disappear. A check whose search fails is
now inconclusive. The four AI checks now see AI code in a file whose name has a space, and
may report a finding they did not report before. `tools/baseline-diff.py` shows what moved.

Changed: validator 0.6.2 (the report change above). `examples/` is still the 0.6.0 sample
run and says so in its header; its §1 shows the older wording.

Deferred, with reasons:

- **The validator does not yet check Protocol §3.6** (a role-only attester must point to a
  signatory record). Telling a role from a name in free text is guesswork; it needs a
  structured field, which is a Protocol change. It goes with the next one, alongside the
  attestation `supersedes` field.
- **`chk-ai-keys-not-in-source` lists BL-IA-02, but the crosswalk does not map it there.**
  Settling it changes the crosswalk, so it goes with crosswalk 0.3.0 and the two new
  controls the adopter proposed.

## [0.7.4] — 2026-12-14

**An independent review of 0.7.2 and 0.7.3 found that several of their claims were wrong,
and that the self-test they relied on was weaker than it said.** The reviewer was a
separate AI agent with no access to how the work was done, asked to find what was false
rather than confirm what was true. The fixes were then reviewed the same way, three
times, by fresh reviewers. Each blocked the draft in front of it. The second found that four of the
draft's claims were overstated in the very way the first review had objected to, and that
the self-test missed 18 of 20 real breakages it tried. The third found 17 of 18 more, mostly
through gaps in how the self-test ran the gates. The fourth found no way for a bad bundle
to reach the site, but found five more untested breakages, more detector cases and five
false claims, and its check of the fixes found two more of each. Those four rounds are folded in here; the later reviews of this release are described below. The
maintainer has asked for a review like this before any change is proposed for merge. That
is a practice he follows, not something the repository enforces.

The lesson is the one this project asks of others: a claim of completeness about a check
was wrong each time it was made. What follows names what is tested, and the self-test's
coverage is stated as a list of breakages it catches, not as an assurance that none
remain.

What was claimed, and was not so:

- **"Both jobs refuse any ref but `main` themselves, whatever the settings page says"**
  (0.7.2). A branch runs its own copy of the workflow, so a check written in the workflow
  can be edited away by whoever writes the branch. The control is the environment's branch
  rule in GitHub settings. The workflow's conditions stop accidents only. The workflow,
  DEPLOY.md and the self-test now say so.
- **"Every new check was mutation-tested — eleven deliberate breakages, eleven caught"**
  (0.7.2). This was true of those eleven, and it was read as more. Most of the self-test's
  checks confirmed that some text was present, not that the gate did anything. The first three
  reviews found 44 ways to break a gate and keep the self-test green (9, then 18, then 17),
  and the fourth found more.
- **"Byte-for-byte"** (0.7.2, 0.7.3). The verifier compared 6 of the site's 114 files.
- **Preflight could be walked past.**
  - It judged only the first credential-shaped string on a line, so a redacted example
    hid a real credential after it. Minified files are one line long.
  - It ignored symbolic links.
  - It did not know Stripe or Google API keys, `.git-credentials`, a credential written
    as JSON (`"password": "…"`) or as an env file line (`PASSWORD=…`), or UTF-16 text.
  - It excused any match that contained `<redacted>` anywhere.
  - Its version check passed when a version was missing.
- **The self-test missed two ways to trigger the deploy:** `pull_request_target`, and the
  flow-style `on: [push, pull_request_target]`.
- **`chk-iac-present` passed on a deploy tool that was only mentioned.** That covered a
  step name, an `echo`, a comment, a heredoc that is only data, a job or step switched off
  by an `if:` (written in any order, with a quoted key, or as an expression that is never
  true), shell logic that never reaches the command, a `--dry-run`, and a target that is
  this machine. Two rewrites of its detector in this release still passed some of these;
  the reviews found them. The check's definition did not mention the deploy-pipeline
  rule it had applied since 0.7.3.

Changed:

- **`tools/preflight-deploy.py`:**
  - judges every match on a line;
  - refuses symbolic links, files named `.env*` or `wp-config.php`, and files that begin
    with a compressed-archive signature — compressed data that does not begin a file
    (a zip appended to an image, a raw zlib stream, WOFF2) is not detected;
  - reads UTF-16 of either byte order by its byte-order mark;
  - adds the missing credential shapes and file names, and matches a credential key with
    a prefix or suffix (`DB_PASSWORD=`, `client_secret:`, `AWS_SECRET_ACCESS_KEY=`) —
    values shorter than 12 characters or containing spaces are still not caught;
  - lets a published example or redaction marker excuse a match only if, with it
    removed, what remains no longer looks like a credential;
  - fails when any version string is missing.

  It states what it still cannot see: text compressed inside another format (a PNG text
  chunk, a PDF stream), and other encodings.
- **`tools/verify-deployment.py`:**
  - compares **every file in the bundle** byte for byte with the live site. The one
    exception is `.htaccess`, which Apache never serves.
  - probes every file git tracks under `tools/` and `.github/`, counts only HTTP 403,
    404 or 410 as absent, and fails if it cannot list them. `CNAME`, `.nojekyll` and
    `.gitignore` are probed too.

  It does not list the server. A file left there by an older release, and no longer in
  the bundle, is still not seen.
- **`.github/workflows/deploy.yml`:**
  - refuses to publish unless the commit is still the head of `main`, so re-running an old
    deploy cannot put old code back over new;
  - searches the bundle for the deploy password itself before sending anything, and
    treats a search that could not run as a failure;
  - rejects a credential containing a line break;
  - keeps every `${{ }}` expression out of its scripts, so what runs on GitHub is what
    the self-test runs.
- **`tools/build-site-bundle.sh`:**
  - ships the files git tracks, read from the working tree (in CI, a clean checkout of the
    commit);
  - refuses to build when a tracked file is missing, when the folder is not a git
    checkout, or when the repository contains a submodule;
  - excludes `tools/` only at the top level;
  - resolves its output path before changing directory, and refuses one inside the
    repository or containing it. A relative path used to resolve against the repository, so
    `build-site-bundle.sh catalog` deleted `catalog/`.
- **`tools/checks/_deploy_detect.py`** (new) is deliberately narrow, and each narrowing
  errs toward "does not count", which the check reports as inconclusive:
  - Only GitHub Actions workflows are read, only those with a push trigger, and only those
    directly in `.github/workflows/` (GitHub ignores subfolders). Branch filters are not
    evaluated, so a push trigger that matches no branch still counts — a stated gap. A
    job that needs a switched-off job is switched off; a step whose shell, or whose job's
    or workflow's default shell, is not bash or sh does not count. A job's matrix is not expanded, so a job with an empty matrix still counts — a
    stated gap. Other CI systems' pipelines are listed but no longer counted, because
    their conditions are not parsed. This is a change: before
    0.7.4 a GitLab or Jenkins file passed if a deploy command appeared anywhere in it.
  - A job or step with an `if:` counts only when the condition is a recognised branch or
    event test, `success()` or `always()`.
  - Only commands at the top level of a step's script count: not inside an `if`, loop,
    `case` or function, not after `exit`, not behind `true ||` or `false &&`, including
    across a line break.
  - Deploy tools are recognised in their plain forms. Global options before the
    subcommand, wrappers such as `npx`, and `lftp -e`/`-f` are not, and are listed in its
    docstring.

  `iac_present.sh` uses it, passes filenames intact, and is inconclusive — never a pass —
  without Python. The check's definition and its output now state the rule and point to
  attestation for a deploy it cannot see.
- **`tools/selftest_deploy.py`** now runs the gates instead of reading them:
  - It extracts each gate step's own shell from the workflow and runs it with GitHub's
    shell flags and standard environment variables, under both events that can start the
    workflow. Stand-ins for `git`, `grep` and preflight refuse any call but the reviewed
    one; the `lftp` stand-in accepts only a single `-c` script, whose commands are checked
    one by one. Each gate is run against inputs it must accept and inputs it must
    refuse. What it cannot reproduce is GitHub itself: the runner image, and the
    environment's branch rule.
  - It requires each lftp session to run exactly the reviewed commands.
  - It requires the publish and validating jobs' steps in an exact order, with no step
    switched off.
  - It requires each gate to receive exactly the secret or output it was reviewed with.
  - It requires the lftp settings to be exactly the reviewed set.
  - It plants every credential shape, file name, encoding and version fault preflight
    claims to catch.
  - It drives the verifier against a fake site that serves the toolkit, drops files and
    alters files of each type, and once over real HTTP against a local server.
  - It confirms the bundle digest changes when one byte or one file name does.
  - It builds from scratch copies to prove the builder's rules.
- **`tools/selftest_mutations.py`** (new) breaks one protection at a time in a scratch
  copy — 91 of them, every one the reviews found included, except one that turned out not
  to break anything (giving the target check's `site` lookup a default still stops the
  step one line later, where the field is read directly). The self-test must report a
  failure on each; a crash does not count as noticing. It runs as part of
  `tools/selftest.sh`. Passing shows the self-test catches these breakages, not that no
  other breakage exists.
- **Self-test gate 11** now holds five real deploys and thirty-eight near-misses, every
  one from the reviews included.
- **Self-test step 1** now parses JSON in hidden folders too; `.well-known/` had been
  skipped.
- **DEPLOY.md:**
  - stale lines corrected: the toolkit is not served from the site, and validation runs
    on pull requests and pushes to `main`, not on every push;
  - three limits recorded: the required check — the workflow, `tools/selftest.sh` and the
    self-tests — is defined by the pull request it judges; the validator runs over this
    repository with `--fail-on never`; and the head-of-`main` check reads the repository
    without a token, so it works only while the repository is public.
- **README** links to `tools/` now point to GitHub, since the site does not serve that
  folder.

**Fixed — `chk-no-secrets-in-repo` could not fail.** Its pattern begins with `-----BEGIN`,
which grep read as an option: grep exited with an error on every file, the check discarded
the error, and it reported a pass whatever the repository held. It has very likely done so
since it was written, for this project and for every adopter. BL-IA-02 was reported as
satisfied on that basis. Found by the independent review of this release.

**Rebuilt — both secret checks are now one scanner, `tools/checks/_secret_scan.py`.** Three
further reviews of grep-based fixes kept finding ways the checks passed without looking: an
unreadable or empty file list; a placeholder word anywhere on a line excusing a real key; a
merge conflict hiding a file; one line in `.gitattributes` (`* binary`) making git skip every
file; a colour setting breaking the output. Patching pattern by pattern was not converging,
so the maintainer chose to rebuild. The scanner:

- reads the staged content of every tracked file itself (`git cat-file`, with replace objects
  off), so a file deleted or cleaned in the work tree is still searched, unusual file names
  are handled, and neither `.gitattributes` nor `git replace` can hide a file. It decides
  what is binary itself, and reads UTF-16 and UTF-32 with a byte-order mark;
- searches the whole repository from its top level, wherever it is started;
- reports **inconclusive**, never a pass, when git cannot list or read the files, when a merge
  is unresolved, or when nothing in scope could be searched;
- judges each value, not each line: a placeholder excuses only itself, and a credential-named
  variable counts only when its value looks like a credential rather than a word, path,
  constant or template reference. In source code only quoted values count, because an
  unquoted value there is code; in configuration, `.env` and shell files they count too;
- never prints a credential it finds, only file, line, kind and the first four characters;
- finds more: private key headers of every type and case, including PKCS#8, encrypted and
  PGP (`PRIVATE KEY BLOCK`); AWS, GitHub, Slack and Stripe tokens; OpenAI's current
  `sk-proj-` and `sk-svcacct-` keys; and credentials in JSON, YAML and `.env` form, with
  prefixed names (`DB_PASSWORD`, `"client_secret":`, `openAiApiKey`). Run over 12,551 text
  files of Python's standard library, installed packages and documentation, it reports seven
  matches, each a literal credential-shaped string: RFC example tokens, an example password
  and a key-header constant. Pathological lines that took the grep and regex versions tens of
  seconds take milliseconds.

Exactly what each check matches, and what it does not search, is stated once, in its
definition under `checks/`; the statements point there. Not searched or not matched, in
short: binary, empty and untracked files, submodules, history, values containing whitespace,
names with a further suffix (`DB_PASSWORD_PROD`), credentials inside URLs, other providers'
token shapes, and lock, sum, minified and map files, `attestations/`, `evidence/` and declared
output paths. Preflight, which guards the site, uses its own patterns, tuned so that a false
alarm is the cheaper mistake; neither set contains the other.

**Self-test gate 12** plants 56 secrets in scratch repositories: in nested, hidden, test and
config paths; in JSON, YAML, INI, `.env`, UTF-16 and UTF-32 files; past the first line, past
8 KB and at the end of a 1.4 MB file; in a file deleted from the work tree, a staged-only
change, and behind `.gitattributes`, `git replace` and colour settings; and when the check is
started from a subdirectory. It requires each to fail, give the right file and line, and print
no more than four characters of the value. It requires a pass with exact counts on clean
repositories, placeholders and a corpus of ordinary code that looks a little like credentials;
an inconclusive result whenever git cannot list or read the files, nothing is in scope, or a
merge is unresolved; and that reports mask values while keeping the text around them.
**`tools/selftest_secret_mutations.py`** (new) then breaks the scanner 37 ways, each in a
scratch copy, and requires gate 12 to notice every one. Every other check was run with a grep that
logs search errors, on this repository and on a sample one: none occurred.

Adopters should re-run the validator. A secret these checks should have found may be in
your repository.

**Fixed — reports could carry a found credential unmasked, and masked ordinary prose.** The
validator (now **0.6.1**) masks with the scanner's own rules, in a report mode that treats
check output as prose: a value assigned to a credential name is masked even when text follows
it, and from eight characters. Overlapping matches are merged before anything is replaced, so
no surrounding text is lost. A value assigned to `ANTHROPIC_API_KEY` or `DB_PASSWORD` used to
pass into reports unmasked, while ordinary prose that set a password or token name to a plain
phrase, and file paths with such a name before a colon, were mangled. A redacted private key is now written as
`<redacted private key>`: it used to be a key header followed by `<redacted>`, which the
secret checks and preflight then matched in any report that quoted it. Preflight's allowance
for that string never worked, because the matched header does not include the marker. The
published examples are 0.6.0 output; only the maintainer's name in them has been replaced
(see below).

**Changed — the deploy self-test builds its fake credentials at run time.** Once fixed, the
secret check failed on this repository's own test fixtures: a private key header, a token
and fake passwords written out in `tools/selftest_deploy.py`. They, and the fake AWS key and
FTP password beside them, are now assembled when the test runs, as
`tools/selftest_deviations.py` already did, and produce exactly the same values, so the
deploy tests test the same things. The deploy self-test also plants a PGP key block now. No
path was excluded from either check to make it pass. **ADOPTING §8b** now offers this as one
of two honest ways out of a test fixture failing a check; it used to say only "record a
deviation".

**Changed — `AI-USE.md` 1.1.** Version 1.0 barred a model from writing implementation
statements or exclusion reasons. 1.1 allows them to be drafted with AI assistance; the
maintainer checks each against the evidence and adopts the final wording, and answers for
it. A model still never decides a result, is told a password or merges to `main`. The
reason: a baseline that needs a security specialist to write every sentence cannot be
followed by most of the organizations it is for. 1.1 also declares what 1.0 left out: Claude
works as an agent that commits and pushes to working branches, through a GitHub connection
the maintainer set up, and separate Claude agents review changes before merge, which is the
maintainer's practice rather than something the repository enforces. "Reviewed before it is
committed" is now "approved before it is merged to `main`", which is what happens. The
attestations and statements that cited version 1.0 are renewed.

**Withdrawn — the `chk-ai-keys-not-in-source` deviation** declared on 2026-12-11. The check
passes: the tests build their fake keys at run time, and the published examples carry only
redacted copies.

**Statements corrected.** BL-CM-01, BL-IA-02, BL-AI-03 and the `chk-iac-present`
attestation no longer claim that the workflow enforces the main-only rule itself, that a
deviation stands, or that the validator's findings gate a deploy. They name the by-hand
fallback and point to where the credential scans' limits are stated. BL-IA-02 names the
one credential the system holds and the others involved in operating it. BL-SC-02 is no longer excluded: the system holds
one non-public value, the FTP deploy password, so an assessor could fairly dispute the
exclusion, and by the project's own rule a contestable exclusion stays in scope. It is now
implemented by inheritance from GitHub, which encrypts the secret, and recorded as not
tested, because nothing in the repository can verify that. BL-CP-01
and the restore-test attestation no longer say the site is deployed by hand. BL-AC-01 and the access-review
attestation record a new review that covers Claude's GitHub App. DEPLOY.md no longer says
preflight catches anything credential-shaped.

**Changed — Protocol 0.1.2: an attester may be shown by role (§3.6).** An attestation must
still name the human who gives the answer, but a published record may show the role
instead, where naming a private individual in public is not appropriate. The attestation
says so, the organization keeps a non-public signatory record naming the human behind each
one, and it discloses that record to an assessor or relying party on request. The human is
still named and answerable; the name is not published. A role with no signatory record
behind it is not an attestation. Optional: adopters who name their attesters change nothing.

**Changed — the maintainer is no longer named in public files.** The Foundation's
attestations, `baseline-scope.json`, `AI-USE.md`, the registry record and the published
examples show the Maintainer role under §3.6, saying so; the signatory record is kept
privately. The scope's role no longer names a person, so reports and OSCAL output show the
role alone. `DEPLOY.md`, the deploy workflow and a deploy test no longer name the hosting
account's username, its home path or the other sites it hosts. Earlier releases and the
repository's commit history still identify the maintainer and the hosting account; this
release does not rewrite history.

## [0.7.3] — 2026-12-12

**Three implementation statements in the Foundation's own record said things that were not
true, and one of them had been untrue since it was written.** Found while bringing BL-CM-01
up to date after the first automated deploy.

- **BL-CM-02** said the self-validation check must pass before a change can land and that
  the rules were enforced for administrators. Branch protection on `main` enforced neither:
  it blocked force pushes and deletion, and nothing else. **BL-CM-01** said every change
  lands through a pull request and that a failure blocks the merge — also unenforced.
  The maintainer chose to make the claims true rather than reword them: `main` now requires
  a pull request (no approvals, since there is one maintainer), requires the `validate`
  check to pass, and applies both to administrators.
- **BL-IA-02** said the system holds no credential. Since 0.7.0 it holds one — the deploy's
  FTP password — and the statement now says so, with how it is scoped.
- **BL-CM-01** now describes what it is actually about: the build and deploy are declared in
  source, and the three things still configured by hand (the FTP sub-account, the
  environment's branch rule, the secrets) are named rather than left out.

**BL-CM-02 was reported as "not tested", not as the exception its statement described.**
The branch-protection check needs GitHub's admin API, which the record is not generated
with, so it was inconclusive and nothing stood in for it. The maintainer now attests the
answer — *no*: `main` blocks direct pushes but requires no approving review, because there
is one maintainer — so the record shows BL-CM-02 as the exception the statement says it is.

Foundation record at 0.7.3: 26 controls — 10 satisfied, 6 exceptions, 0 accepted
deviations, 9 not applicable, 1 not tested. BL-CM-01 moved from exception to satisfied (by
the deterministic check, not by attestation); BL-CM-02 moved from not tested to exception.

The maintainer's attestation for `chk-iac-present` changes from *no* to *yes*: its own
closing condition was "declaring the build and deploy", and run #3 of the deploy workflow
did that end to end on 2026-12-12.

**`chk-iac-present` now recognises an lftp reverse mirror as a deploy.** Its rule has always
been that a CI job which demonstrably deploys counts, verified by content; its list of
deploy commands simply did not include lftp, so it reported this repository's deploy as
"none of them deploys anything", which was false. This check was once widened to improve
this project's own score and passed on web server rules (introduced in 0.5.0, reverted in 0.6.0), so the change is held
by a new self-test gate: five fixture repositories — one real deploy and four near-misses
(lftp installed but unused, a mirror in a comment, tests only, `mirror` without lftp). Both
directions were mutation-tested: reverting the detector fails the real deploy; widening it
to "lftp alone" fails two near-misses. The change makes BL-CM-01 satisfied by a
deterministic check rather than by attestation — which is why it is called out here.

Also: the deploy's credential check names the secret to create (`CPANEL_FTP_HOST`), not the
variable it is read into (`FTP_HOST`); and `/VERSION` is served as `text/plain` instead of
downloading, via a `<Files>` rule in `.htaccess`.

## [0.7.2] — 2026-12-12

**An independent review of the deploy before its first real run found two blockers, two
security gaps and two more fail-open paths.** None had published anything — no run has
reached the upload yet — but every one would have, or would have failed only by luck.

Blockers — the deploy could not have worked:

- **`ftps://` is implicit FTPS on port 990, which cPanel does not support.** It is now
  `ftp://` with `ftp:ssl-force true`: explicit AUTH TLS on port 21, still refusing
  plaintext, still encrypting the data channel, still verifying the certificate.
- **The `production` environment already existed, with no branch restriction.** GitHub
  creates an environment automatically the first time a workflow names it, so the 0.7.0
  run made one. The setup instructions said to create it. Both jobs now also refuse any
  ref but `main` themselves, so a manual dispatch from a branch cannot publish that
  branch, whatever the settings page says.

Security:

- **Unpinned PyPI packages ran in the job that held the password.** Validation installs
  compliance-trestle and its dependency tree; any of those runs code on its machine, and
  the FTP password arrived in a later step on the same machine. The workflow is now two
  jobs on two machines. Only the second holds the credential, and it runs nothing from a
  package registry. It rebuilds the bundle and refuses to publish unless the digest
  matches the one the first job approved — confirmed deterministic across builds.
- **Nothing checked the FTP account was pointed at the right directory**, and cPanel's
  default for a new FTP account is a folder under `public_html` — on this hosting account,
  a different live site. The publish job now reads `.well-known/baseline.json` through the
  account and refuses to write unless it names Baseline Foundation and this site.
- No checkout leaves the job token in `.git/config`; `self-validate` declares read-only
  permissions instead of inheriting the repository default.

Fail-open paths, the class this project treats as most serious:

- **Preflight scanned only an allowlist of text extensions.** A credential in a `.php`,
  `.xml` or `.ini` file — anything nobody listed — shipped unread. Demonstrated: the old
  preflight passed a `.php` containing an AWS-key-shaped string. It now scans every file,
  and refuses any file named like a key (`.pem`, `.key`, `.env`, `id_rsa`…) outright.
- **The verifier counted "could not reach it" as "confirmed absent"** for the paths that
  must not be served. A timeout is not evidence a file is gone; it is now a failure.

`tools/selftest_deploy.py` grows from 10 checks to 20, including a fake-site test of the
verifier with a positive control. Gate 10 now checks the shell per job rather than per
file, since one defaults block would otherwise vouch for a second job without one. Every
new check was mutation-tested — eleven deliberate breakages, eleven caught.

Not tested here: the two lftp commands. Installing lftp in the review sandbox was blocked,
so their syntax is checked but not exercised. If either is wrong, the step fails before
anything is written.

## [0.7.1] — 2026-12-12

**0.7.0 said the site deploys itself. On its first run it did not, and the way it failed
was worse than the failure.** The preflight step was written as

```
python3 tools/preflight-deploy.py "$RUNNER_TEMP/site" | tee -a "$GITHUB_OUTPUT"
```

GitHub's implicit shell on Linux is `bash -e`, which does **not** set `pipefail`. In a
pipeline, the step's exit status is the last command's — `tee`'s — which is always 0. So a
preflight that *failed* would have been reported as passed and the upload would have gone
ahead. That is a false pass in the one gate whose entire purpose is to stop a bad bundle
reaching the web root, and a gate that can silently report success is worse than no gate,
because it is trusted.

The run that exposed it failed for an unrelated reason: `tee -a "$GITHUB_OUTPUT"` appended
every line of preflight's output, including the human-readable `preflight ok: 113 files,
tree digest d50ae4fb…`, which is not `KEY=value`, so GitHub rejected the output file. The
preflight itself had passed. Had its output happened to be key-value only, the defect would
have stayed hidden until the first genuinely bad bundle — and then published it.

- **Every job that runs a shell command now names its shell** (`shell: bash` at the job's
  defaults), which gets `bash -eo pipefail`. All three workflows.
- **The preflight step reads its one output deliberately** rather than piping the whole
  stream into `$GITHUB_OUTPUT`, and fails if `BUNDLE_DIGEST` is absent rather than
  publishing with an empty digest in the record.
- **`tools/selftest_deploy.py` gate 10** fails the build if any workflow runs commands
  without naming bash. Checking for the declaration is exact; hunting for unguarded pipes
  by pattern is not.

Nothing was published during the failed run, which is what the design intended: a preflight
failure means nothing was uploaded and the live site is untouched.

## [0.7.0] — 2026-12-12

**The site deploys itself.** A push to `main` publishes thebaselinefoundation.org, with
nobody in the loop — so the gates are the loop. `.github/workflows/deploy.yml` plus
`tools/build-site-bundle.sh`, `tools/preflight-deploy.py` and
`tools/verify-deployment.py`.

The security design matters more than the automation:

- **The credential is a cPanel FTP sub-account scoped to the one document root**, not the
  cPanel account password. That password controls ten domains, their mail and their
  databases; putting it in CI would mean a single leaked secret costs all of that, to
  publish a static site. Scope the claim to what you can defend, applied to our own
  credential.
- **It lives in a GitHub Environment restricted to `main`**, not in repository secrets,
  and the workflow never runs on `pull_request` — the usual way a secret leaves a
  repository.
- **No third-party action touches it.** The upload is lftp over FTPS with
  `ssl-force`, `ssl-protect-data` and `verify-certificate` all on, so a silent downgrade
  to plaintext is a hard failure rather than a quiet one. The password reaches lftp
  through `LFTP_PASSWORD` and never appears in a command line or the process table.
  Actions that do run are pinned to commit SHAs, because a tag can be moved.

**Every workflow's actions are pinned, not just the deploy's.** `actions/checkout`,
`actions/setup-python` and `actions/upload-artifact` now carry full commit SHAs in all
three workflows. Self-validation decides whether this repository's own record is honest,
so an action that changes silently underneath it matters as much as one in the deploy.
`tools/selftest_deploy.py` gate 9 fails the build if any workflow goes back to a movable
tag; Dependabot still proposes the bumps, so the pin moves in a commit someone read.

**`self-validate` no longer runs on a push to every branch.** Work reaches `main`
through a pull request, and the `pull_request` trigger already validates it there, once,
against the finished branch. Running on every push meant a branch assembled over several
commits reported a failure for each half-finished state — which teaches the maintainer to
ignore the mail. A failure should be rare enough to be worth reading.

**Preflight refuses to publish a bundle that is wrong** — anything credential-shaped,
a missing `.htaccess` or entry point, an included `tools/` or `.github/`, disagreeing
version strings. No warning level: a gate that can be ignored is not a gate. A credential
published to a public web root cannot be unpublished, because it has already been fetched.

**The live site is verified after publishing.** Files are fetched back and compared
byte-for-byte with what was sent, media types are checked so a missing `.htaccess` is
caught, and `tools/` is confirmed absent. A deploy that reports success because the upload
did not error has checked the transport, not the result.

**Added — self-test gate 9 proves the gates work.** It plants a credential-shaped string
in a bundle and fails if preflight accepts it; plants `tools/` and fails if preflight
accepts that; and fails if the workflow ever gains a `pull_request` trigger, loses its
SHA pins, asks for write permission or stops verifying. A gate nobody tests is a gate
nobody knows the state of.

**Fixed — the published examples carried unredacted fixture strings.** `examples/example-artifact.json`
and `examples/example-report.md` were generated before redaction existed in 0.4.0 and were
never regenerated, so the live site was serving the raw credential-shaped test fixtures.
Harmless in themselves — invented, never issued — but it is the exact class of thing the
record should not contain, and **the new preflight gate caught it on its first run**,
before it had ever guarded a deploy. Regenerated at validator 0.6.0, with the OSCAL
examples alongside them.

## [0.6.1] — 2026-12-11

**`chk-branch-protection` could not tell "unprotected" from "unreadable".** Reading the
protection settings needs admin scope, which a CI token does not have, so a protected
branch and an unprotected one produced the same failure. The branch object itself is
readable without admin scope and says whether the branch is protected at all, so the check
now distinguishes the two and says what closing it would cost: an admin-scoped token in the
assessment environment is a long-lived credential with rights over the repository, and an
attestation is the better trade.

**`ADOPTING.md` taught the tooling and not the work.** It never mentioned `output_paths`,
`not_applicable` or out-of-band attestations, so an adopter following it would arrive at a
first run full of untested controls with no idea that most of them were scope work rather
than a tooling gap. It now says where the numbers actually move — justified exclusions,
declaring what checks need, answering judgment controls honestly — and warns against the
fourth move, which is widening a check until it passes. Two were widened that way in 0.5.0
and both were false passes.

**Registry schema is 0.2.0, and says so.** The summary shape changed incompatibly in 0.5.0
— seven counts that reconcile, where `not_tested` had folded three outcomes together and
accepted deviations were not counted at all — but `registry_version` stayed at 0.1.0. A
consumer written against the old shape under-reports what was left untested.

**`.well-known/baseline.json` now publishes** the attestation schema, both attestation
examples, `AI-USE.md` and this project's own scope file. They existed and were unreachable
from the machine-readable entry point, which is the only thing an adopter's tooling reads.

## [0.6.0] — 2026-12-11

Protocol 0.1.1 · crosswalk 0.2.0 · validator 0.6.0.

**Two of the fixes in 0.5.0 were themselves false passes, and both were introduced while
improving this project's own score.** That is worth stating plainly rather than burying:
the widening looked like a defensible generalisation at the time, it raised the
Foundation's satisfied count, and nobody would have caught it from the inside. An external
run did, the same day. The Foundation's own record drops from 10 satisfied to 8 as a
result, and the two controls concerned are now undetermined, which is what they always
were.

**Fixed — `chk-iac-present` accepted `.htaccess` as a baseline configuration.** A repository
passed BL-CM-01 on five files of web access rules, which declare what a server permits on a
path and nothing about how the system or the account hosting it is provisioned. Also
reverted: any CI workflow counting as configuration. A pipeline now counts only where it
**demonstrably deploys**, verified by what the file does — `terraform apply`, `kubectl
apply`, `aws s3 sync`, `docker push` and the like — not by living in `.github/workflows/`.
When web server rules are present the check says explicitly that they are not evidence for
this control, and where they might be evidence instead.

**Fixed — `chk-dependency-scan` read "no lockfile" as "no dependencies".** A repository
passed BL-RA-01 while loading five libraries from public CDNs, one pinned to a GitHub
branch, none carrying Subresource Integrity hashes. An absence of a manifest is not an
absence of components — the same mistake the not-applicable rule was written to stop, three
sections further down the same release. Before concluding there is nothing to scan, the
check now looks for remotely loaded scripts and stylesheets, vendored minified libraries,
native project files and submodules, and reports inconclusive with the list and an SRI
count when it finds any. Inconclusive rather than failing, because the detection is
heuristic and a scan may exist outside the repository.

**Fixed — `chk-least-functionality` searched files that could not contain the problem.** It
matched any `.yaml` in the repository, so it would scan a test workflow for world-open
ingress, find none, and pass. All three checks now share one definition of what counts as
an infrastructure declaration, in `tools/checks/_lib.sh`, because they had drifted apart
once already.

**Fixed — `chk-model-registry-versioned` checked evaluation per model, not per use.** An
entry passed while citing evaluation data for one use and `"none recorded"` for another
under the same model. A model evaluated for triage is not thereby evaluated for
summarisation. Each listed use now needs its own evaluation reference.

**Added — `out_of_band` on an attestation.** Where a deterministic check cannot run in the
assessment environment but the test was genuinely performed somewhere else, the attestation
can now record why it could not run, when and where the evidence was collected, the
procedure, and a digest of the captured output. The report then reads *"Examine — the test
could not run here (reason), and was performed out of band: evidence collected
&lt;time&gt; from &lt;host&gt;"* rather than leaving the control undetermined or implying it
was tested in place. It remains an assertion, and the report says so: it rests on the named
person having run it and on the stated conditions still holding.
`examples/attestation-out-of-band.example.json` shows the shape.

## [0.5.0] — 2026-12-11

Protocol 0.1.1 · crosswalk 0.2.0 · validator 0.6.0.

The Foundation's own published record went from 4 satisfied and 19 untested of 26, to
**10 satisfied, 5 exceptions, 1 accepted deviation, 8 justified exclusions and 2
untested**. Nothing was hidden to achieve that. The work was: scoping out what genuinely
does not apply and writing down why, answering the judgment controls honestly, and fixing
two checks that were reporting an absence of files as an absence of configuration.

**Added — `AI-USE.md`.** Baseline publishes ten AI governance controls, so it now declares
its own AI use: this repository is written with AI assistance, the assistance may not
decide a control result, write an implementation statement or justify an exclusion, and
authorship by a model transfers no responsibility. A project that asks others to declare
how they use AI and does not declare its own is asking for a courtesy it will not extend.

**Added — the Foundation's attestations are committed**, not ignored. Ten of them, each
naming a human, a date and what was examined. Four say **no**: multi-factor authentication
is not enabled on the only account that can publish, backups have never been restore-tested,
the incident response process has never been exercised, and no remediation window is
defined. Those are now exceptions with owners and due dates in the record, which is a
better document than one that called them untested. `.gitignore` no longer excludes
`attestations/` or `evidence/endpoints.txt` for this repository, because an attestation
that exists only on a maintainer's laptop is not evidence.

**Fixed — the Registry merged "not applicable" with "not tested".** The Protocol says those
must never be conflated, and the Registry page conflated them, while dropping accepted
deviations from the summary entirely so the counts did not add up to the control total. The
entry now carries seven separate counts, `registry_entry.py` refuses to write an entry whose
arithmetic does not reconcile, and the page explains what each one means and why a record
showing its gaps is more credible than one without.

**Fixed — two checks read an absence of files as a finding.** `chk-iac-present` looked only
for Terraform, Kubernetes and Docker, so a system built and deployed by a pipeline — with
its configuration sitting in `.github/workflows/` all along — was reported as having no
baseline configuration. It now recognises CI pipeline definitions and web server config.
`chk-branch-protection` reported "no approving review required" identically whether
protection was absent or merely incomplete; it now lists what protection exists, and says
plainly that a single maintainer cannot satisfy the control alone.

**Fixed — the OSCAL plan of action carried a field OSCAL does not have.** `responsible-parties`
is not valid on a `poam-item`; the owner now travels as namespaced properties with the role
id and party uuid resolving against metadata. Caught by the validation gate, which is what
it is for.

## [0.4.0] — 2026-12-11

Protocol 0.1.1 · crosswalk 0.2.0 · validator 0.6.0.

Everything here came out of the first run against a real codebase that nobody had tuned
for. The findings were almost all of one kind — a result that looked more definite than
the evidence behind it — which is the failure mode this project exists to prevent, so
they are fixed as defects rather than filed as improvements.

**A check can no longer declare a control not applicable** (Protocol §6.15, conformance
clause 12). Two checks returned NOT APPLICABLE when they found no infrastructure or
dataset files, and the report duly excluded the controls — for a system whose scope file
carried implementation statements for both. A check that finds nothing has established
that it found nothing; a system provisioned elsewhere looks identical from where it
stands. Exit code 3 is retired: the validator records it as inconclusive, with a note
saying where the claim belongs, and the self-test fails any check script that still uses
it. Attestations answering "not applicable" are treated the same way.

**Four checks that passed on a word now parse structure.** They were matching keywords and
reporting the match as evidence: a guardrail check that passed on weather-forecast files
containing "blocked"; a prompt check that passed on status pages containing `system:`; an
authorization check that passed on patch scripts mentioning authorization; a model-registry
check that passed on field *names*, so `"evaluation": "none recorded"` satisfied it.

- `chk-guardrail-logging-configured` reads the `guardrails` block of `ai-inventory.json`,
  requires a control point that exists, an action on violation, and a log sink the control
  point actually references.
- `chk-prompts-version-controlled` requires prompt artifacts — tracked files whose purpose
  is to hold prompt text, or paths the AI inventory declares — and fails on empty ones.
- `chk-model-registry-versioned` parses the registry and rejects placeholder values:
  `none`, `n/a`, `tbd`, `pending`, `not recorded` and the like are absences, not answers.
- `chk-authorization-enforced` passes only on a policy artifact a policy engine evaluates
  (OPA, Casbin, Cerbos, Oso). With keyword matches alone it returns inconclusive **and
  prints them with file and line**, so a reviewer can settle in a minute what a pattern
  cannot settle at all.

**A check that cannot reach something says so.** `chk-tls-minimum-version` tested
reachability first; run without network egress it had been reporting an endpoint that
refuses TLS 1.0/1.1 and completes 1.2/1.3 as a failed handshake. A false fail is the mirror
of a false pass and damages the record the same way. Partial coverage is no longer a pass
either. `chk-mfa-enforced` now detects a personal account rather than returning an
indefinite inconclusive, and says what would close it.

**Added — attestation where a test cannot run** (Protocol §6.16, conformance clause 13).
A deterministic check that comes back inconclusive can be answered by a signed attestation.
The result is recorded as Examine/Interview, never as Test; the check's own output saying
why it could not run stays in the record; and the report says at the point of the result
that it rests on an assertion. This is what makes `chk-mfa-enforced` closable for an
organization whose MFA is enforced at an identity provider no check can query.

**Added — findings carry an owner.** Every finding and every POA&M item now resolves the
`responsible_role` from the scope file through `roles` to a named party, instead of
reporting `Owner: unassigned` beside a scope file that named someone for every control.
The OSCAL POA&M carries it as `responsible-parties` with the party resolved in metadata.

**Added — the record no longer leaks what it reports** (Protocol §6.17, conformance clause
14). A committed `report.md` quotes check output, including the credential-shaped strings a
secret scanner matched, so committing it made the next run fail on the report itself.
Credential-shaped values are now masked wherever check output is reproduced — file and line
survive, the value does not — and `output_paths` in the scope file declares where Baseline's
own output lives so source scanning skips it. Declared exclusions are printed in §1 of every
report: an exclusion the reader cannot see is indistinguishable from a blind spot. Paths are
still never inferred, only declared (§6.14 is unchanged).

**Fixed — `baseline-diff.py` crashed on a deviated artifact.** `SEVERITY_ORDER` predated
`deviation-accepted`, so comparing two artifacts raised `ValueError` part way through. It
now ranks an unknown status at the worst end and labels it as unrecognised, and a new
self-test gate diffs an artifact in every status the validator can emit, plus one it cannot,
so the two files cannot drift apart again.

**Fixed — version strings disagreed.** `VERSION` said 0.1.0 while the changelog said 0.3.1,
which makes an artifact citing a validator version unreproducible by anyone else. A
self-test gate now checks `VERSION`, the newest changelog entry, `.well-known/baseline.json`,
`catalog/crosswalk.json` and the version block in `index.html` against each other.

**Fixed — a copy without executable bits ran no checks at all.** Check commands invoked
their scripts directly, so they needed the executable bit set. Anyone who obtained Baseline
as a zip — or through a filesystem that drops permission bits — got all sixteen
deterministic checks back as inconclusive while the run still printed a tidy summary. That
is the exact failure this project exists to catch, in its own distribution path. Every
command now invokes the interpreter explicitly (`bash "$BASELINE_HOME/tools/checks/…"`),
exit code 126 is reported with the reason rather than as a bare inconclusive, and a
self-test gate rejects any check definition that shells out directly. Verified by stripping
every executable bit from a copy and running it: sixteen of sixteen still execute.

**Added — `schema/attestation.schema.json`.** The example used `"answer": "yes"` with nothing
anywhere stating the allowed answers. There are two, and the schema says why there are not
three.

**Changed — the repository moved** to `baseline-foundation/baseline`, under its own GitHub
organization. A specification published from an individual's account asks a reader to trust a
person; one published from an organization asks them to trust a body that can take
maintainers, outlive its founder and be audited.

## [0.3.1] — 2026-12-11

**Added — deviations.** A check can fail for a reason that is not a defect: a credential
pattern matching a fixture in a redaction self-test, for instance. The answer is neither
to edit the fixture nor to teach the check to skip test paths — a real key in a test file
is still a real leaked key. A `deviations` block in `baseline-scope.json` now records that
a named person accepted a failing result, with a justification, a date and a **required**
expiry.

- The check still runs, still fails, and its evidence stays in the index. A deviation adds
  information; it never removes a result.
- The control becomes `deviation-accepted` — an exception, **never satisfied**. Baseline
  records that a human accepted a finding; it does not decide the finding was wrong.
- Expiry is required with no default, and a lapsed deviation is reported as lapsed rather
  than dropped. An incomplete one is reported and not applied.
- Report §5.1 lists deviations beside the raw check output, because the validator cannot
  verify a justification covers everything the check reported — a limitation now stated in
  the spec and in the report's appendix.
- OSCAL: the risk carries `status: deviation-approved` with a `risk-log` entry recording
  who accepted it and why; the finding stays `not-satisfied`. (`risk` has no `remarks`
  field — found by validation, not by reading.)
- `--fail-on fail` no longer breaks on a deviated exception; `--fail-on any` still does.
- Protocol §6.14 and conformance clause 11. New `schema/scope.schema.json`.
- Self-test gate 8 asserts a deviation can never produce a satisfied control, that the
  check's own result is untouched, that evidence is retained, and that expiry is enforced.
- Validator 0.5.0.

## [0.3.0] — 2026-12-11

Crosswalk 0.2.0. AI governance, the three missing checks, and the pieces the architecture
described but did not serve.

**Added**
- **AI control family** `BL-AI-01` … `BL-AI-10`: AI and agent inventory, model/prompt change
  control, provider credentials, adversarial testing, guardrail logging, supplier
  classification, shadow-AI discovery, AI incident exercises, acceptable use, and training
  data provenance. Six are deterministic.
- **Two new frameworks in the crosswalk**: ISO/IEC 42001:2023 Annex A and the NIST AI RMF,
  alongside the existing SOC 2 common criteria that an examination applies to AI. Eight
  frameworks, 26 controls, 27 checks.
- **Checks for the three controls that had none**: `chk-authorization-enforced`,
  `chk-least-functionality`, `chk-encryption-at-rest`.
- **`tools/baseline-diff.py`** — impact diff between two artifacts: regressions, mapping
  changes, checks whose question changed, and the specific checks to re-run.
- **OSCAL plan-of-action-and-milestones** as a fourth document, derived from the same
  findings so corrective actions are never maintained separately.
- **The Registry** (`/registry/`): entry schema, `tools/registry_entry.py`, a rendered
  index, and the Foundation's own repository as the first entry — exceptions and all.
- **`tools/selftest.sh`** — eight gates, run locally and in CI: JSON, registry/crosswalk
  agreement, check-script syntax, validator against a bare repo and against itself,
  artifact schema, OSCAL structural gate, diff, and registry digests.

**Changed**
- Crosswalk 0.2.0; validator 0.4.0. The hero band now shows all eight frameworks, and the
  site carries an AI assurance section, a Registry, and twelve adoption-kit resources.
- `catalog/upstream.json` tracks fourteen sources: ISO/IEC 42001, ISO/IEC 42006, the NIST
  AI RMF, AICPA TQA 9561 and the EU AI Act join the nine security sources. The five AI
  entries carry `confidence: secondary-source` — they were verified against advisory and
  vendor reporting rather than the standards bodies, and the monthly drift job says so
  rather than implying they were confirmed at the source.
- CI runs the self-test, then the validator, then real OSCAL validation.

## [0.2.0] — 2026-12-11

The output is now a package an assessor can work from directly.

**Added**
- **OSCAL 1.2.3 export** (`--oscal-dir`): system-security-plan, assessment-plan and
  assessment-results. The check registry becomes the plan; the implementation statements
  become the SSP; the run becomes the results, with observations, findings and risks.
  Risks carry the remediation deadline, so a POA&M falls out of the same data.
- **Implementation statements**: `baseline-scope.json` now carries system characteristics,
  named accountable roles, and a statement per control of how it is implemented. Report
  §3.1 renders them and §3.2 reconciles statement against evidence, naming every control
  that has one without the other.
- Protocol §6.12–6.13 (implementation statements, machine-readable export) and two more
  conformance clauses in §9.
- `tools/validate_oscal.py`: reads all three documents through the NIST models, then
  imports them into a scratch trestle workspace and runs the full validator set. CI calls
  the same script on every push, and also fails if the published examples drift from the
  current crosswalk. A missing trestle is a skip, never a pass.
- Published example package under `examples/oscal/`.

**Validated**
- All three documents validate against compliance-trestle 5.2.2 (OSCAL 1.2.1 models) and
  pass `trestle validate -a` with no warnings, across three shapes: a fully populated
  system, a bare repository with nothing evidenced, and this repository itself.

**Fixed during validation** — found by running the real tool, not by reading the spec:
- Empty arrays were emitted for controls with no observations. Every OSCAL array is
  `minItems: 1`, so empty lists are now pruned rather than serialised, and the structural
  gate flags them.
- `import-profile` pointed at NIST's published 800-53 profile, whose own imports use
  `../..` relative hrefs that consuming tools refuse to resolve — any SSP referencing it
  failed to import. It now points at the **resolved** baseline catalog, which is
  self-contained.
- Back-matter resources that nothing referenced were replaced by direct links, removing
  the link-validator warnings.

**Changed**
- A control scoped out as not applicable is carried in OSCAL `exclude-controls` with its
  justification instead of being emitted as a finding with status `satisfied` — OSCAL has
  only satisfied/not-satisfied, and marking an untested control satisfied misstates the
  assessment. Protocol §6.13 now forbids it.
- Finding reasons use the conventional `fail` / `other` tokens, with the precise Baseline
  result carried as a property.
- Validator 0.3.0.

## [0.1.1] — 2026-12-11

Reporting rebuilt so the output is laid out the way a third-party assessor reads one.

**Added**
- Protocol §6.6–6.11: reporting in the assessor's own numbering, distinguishing the six
  reasons a control is not satisfied, the evidence index, the exceptions register,
  vocabulary mapping, and period-of-coverage honesty.
- Report §4 pivots every result onto each framework's own reference numbers.
- Exceptions register with severity, affected references, owner and remediation dates
  (30/90/180 days by severity).
- Evidence index: every item identified, timestamped and SHA-256 hashed at collection.
- `baseline-scope.json`: boundary, component inventory, and justified exclusions
  (`examples/baseline-scope.example.json`).
- Review and sign-off block, independence statement, and a limitations appendix.
- Appendix mapping Baseline results to OSCAL/SAR, SOC 2 and ISO 27001 vocabulary.
- Published example report and artifact for a fictional system under `examples/`.

**Fixed**
- Check commands resolved relative to the assessed repository rather than the Baseline
  checkout, so every deterministic check reported `inconclusive` when run against any
  repository other than Baseline's own. Commands now resolve through `$BASELINE_HOME`,
  and exit 127 is reported as inconclusive rather than silently mis-ranked.

**Changed**
- `not-evidenced` is no longer a single bucket: `no-check-defined` (tooling gap) and
  `not-applicable` (a scoping claim, requiring justification) are now distinct.
- Validator 0.2.0. Artifact schema gains `findings`, `evidence_index`, `assessor`,
  `controls[].status_detail` and `standards[].references`; existing fields unchanged.

## [0.1.0] — 2026-12-07

Initial public release of the adoption kit.

**Added**
- Baseline Protocol v0.1.0 (draft for public comment).
- Seed control crosswalk: 16 Baseline controls mapped to NIST SP 800-53 Rev. 5, NIST SP
  800-171 Rev. 3, ISO/IEC 27001:2022 Annex A, AICPA TSC (SOC 2) common criteria, and the
  HIPAA Security Rule.
- JSON Schemas for checks, artifacts and the crosswalk.
- Check registry: 13 checks (7 deterministic, 6 judgment).
- Reference validator (`tools/baseline-validate.py`), standard library only.
- Verification marks and brand rules.
- `catalog/upstream.json` pinning every upstream standard version, with verification dates.
- Monthly upstream currency check (`.github/workflows/upstream-check.yml`).

**Upstream versions pinned at release**
| Source | Version | Verified |
|---|---|---|
| NIST SP 800-53 | Rev. 5.2.0 | 2026-12-07 |
| OSCAL | 1.2.3 (2026-08-07) | 2026-12-07 |
| NIST OSCAL content | 1.6.0 (2026-10-22) | 2026-12-07 |
| NIST SP 800-171 | Rev. 3 | 2026-12-07 |
| Secure Controls Framework | 2026.3 | 2026-12-07 |
| FedRAMP | 2026 Consolidated Rules (Rev5 / 20x) | 2026-12-07 |
| ISO/IEC 27001 | 2022 (incl. Amd 1:2024) | 2026-12-07 |
| AICPA TSC | 2017 (2022 points of focus) | 2026-12-07 |
| HIPAA Security Rule | 2013 Omnibus; update still proposed | 2026-12-07 |

**Known limitations**
- The crosswalk is `seed`: informative, not assessment-grade. Every mapping needs review
  against the authoritative sources before it is relied on.
- `BL-AC-02`, `BL-CM-03` and `BL-SC-02` have no checks yet and will report `not-evidenced`.
