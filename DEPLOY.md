# Deploying this repository as thebaselinefoundation.org

The site and the adoption kit are the same repository, so publishing the site publishes
the files. Every file git tracks is served verbatim, except the tooling and CI files listed
under *What is excluded* below; nothing is transformed.

## Where it is hosted, and how it is published

`thebaselinefoundation.org` runs on **Namecheap shared hosting (cPanel)**, not GitHub
Pages. **Publishing is automated:** every merge to `main` deploys the site, through the
gates listed below. Nobody is in the loop, so the gates are the loop.

| | |
|---|---|
| cPanel | `https://thebaselinefoundation.org:2083/` (server `premium71.web-hosting.com`) |
| Account | a shared hosting account that also hosts other, unrelated sites |
| Document root | `thebaselinefoundation.org/`, in the hosting account's home folder |
| Deploy | `.github/workflows/deploy.yml`, on push to `main` |
| Credential | a cPanel **FTP sub-account** scoped to the document root, in the `production` environment |

`public_html` on that account is a different, unrelated site. The sub-account
cannot reach it, which is most of the point.

### Why an FTP sub-account and not the cPanel password

The cPanel account password controls ten domains, their mail and their databases. Putting
it in CI would mean a single leaked secret costs all of that, to publish a static site.
A sub-account's home directory is fixed to the one document root: compromise it and the
blast radius is the Baseline site, which is public anyway and reconstructible from this
repository in one command.

This is the same reasoning the Protocol applies to everything else — scope the claim to
what you can actually defend — applied to our own credential.

### Two jobs, and only one holds the credential

Validation installs compliance-trestle and its dependency tree from PyPI, pinned by hash. Any
of those packages runs code on the machine that installs it — and could, for instance,
put a fake `lftp` earlier on the `PATH` to catch the password on its way past. So the
workflow has two jobs on two separate machines:

- **validate** has no environment and no secrets. It runs the self-test, the reference
  validator and OSCAL validation, builds the bundle, runs preflight, and hands on the
  bundle's digest.
- **publish** holds the credential and runs only this repository's own scripts, the
  standard library, `lftp` from Ubuntu's signed archive and a pinned first-party
  checkout. It rebuilds the bundle itself and refuses to publish unless the digest
  matches the one the validate job approved.

### The gates

1. **The repository validates itself.** `tools/selftest.sh`, the reference validator and
   OSCAL validation through compliance-trestle. A site that fails the tooling it
   publishes has no business being published by it.
2. **Preflight** (`tools/preflight-deploy.py`) refuses to publish a bundle that contains
   anything matching its credential patterns *in a file of any type* (the file states what
   they cannot see), any file named like a key
   (`.pem`, `.key`, `.env`, `id_rsa`…), that is missing `.htaccess` or the entry point,
   that includes `tools/` or `.github/`, or whose version strings disagree. There is no
   warning level: a gate that can be ignored is not a gate. A credential published to a
   public web root cannot be unpublished, because it has already been fetched.
3. **Same bundle, still current.** The publish job's digest must equal the validate
   job's, and the commit being published must still be the head of `main` — so a re-run
   of an old deploy cannot put old code back over newer code. The head is read with an
   unauthenticated `git ls-remote`, which works because the repository is public; if it
   ever goes private, every deploy will stop at this step until it is given a token.
   The bundle is also searched for the deploy password itself before anything is sent.
4. **Right directory.** Before writing anything, the publish job reads
   `.well-known/baseline.json` through the FTP account and checks it names Baseline
   Foundation and this site. cPanel defaults a new FTP account to a folder under
   `public_html`, which on this hosting account is another live site; one wrong field would
   otherwise mirror Baseline over another live site. If the account reaches anything
   else, the run stops having written nothing.
5. **Explicit FTPS with no downgrade.** `ftp://` with `ftp:ssl-force` (AUTH TLS on port
   21; cPanel does not support implicit FTPS on 990), `ssl-protect-data` encrypts the
   data channel too, `ssl:verify-certificate` refuses an unverified peer. The password
   reaches lftp through `LFTP_PASSWORD`, so it never appears in a command line or the
   process table.
6. **The live site is verified** (`tools/verify-deployment.py`): every file in the
   bundle is fetched back and compared byte-for-byte (`.htaccess`, which Apache never
   serves, is the one file it cannot fetch), media types are checked on a sample so a
   missing `.htaccess` is caught, and every file git tracks under `tools/` and `.github/`,
   and `DEPLOY.md`, is confirmed *absent* — only 403, 404 or 410 count, and "could not
   reach it" is a failure, not absence. It does not list the server, so a file an older
   release left there is not seen. A deploy that reports success because
   the upload did not error has checked the transport, not the result.

Each of these is held by `tools/selftest_deploy.py`, which runs on every pull request and
every push to `main`. Where it can, it runs the gate rather than reading it: each gate
step's shell is extracted from the workflow and executed against inputs it must accept and
inputs it must refuse. It is itself tested: `tools/selftest_mutations.py` breaks one
protection at a time in a scratch copy, and the self-test must report every one. That
shows the self-test catches those breakages, not that no other breakage exists. Three
independent reviews in 0.7.4 found 44 it had missed, which is why the list is long.

Two limits the self-test cannot remove. The required `validate` check that guards `main`
is defined by files in the pull request it is judging — the workflow, `tools/selftest.sh`
and the self-tests themselves — so a pull request that weakens the check is judged by the
weakened check; the defence is that every change is read before it merges, and a change to a workflow
or a test is read most closely. The results shown on a pull request are advice, not approval: an
account that can push branches can make a commit carry a passing check of its own making. The
approval is the maintainer's merge, and after it the deploy runs the self-test and the validator
again from `main` before anything is published. And the reference validator runs over this repository with `--fail-on never`:
it must *execute* cleanly, but this repository's own exceptions do not fail the build,
because they are recorded honestly rather than hidden.

### What is excluded, and why

`tools/build-site-bundle.sh` is the single definition, used by CI and by hand so the two
cannot drift. It ships the files git tracks, read from the working tree, so an untracked
file cannot ship by being present; it refuses to build if a tracked file is missing, if
the folder is not a git checkout, or if the repository has a submodule. `tools/` is excluded because the check scripts contain the literal
credential patterns they hunt for, and the host's upload scanner treats them as malware —
it quarantined an upload once already. The toolkit is served from GitHub instead, and
`.well-known/baseline.json` points there.

### One-time setup

Done once, by a person, because it creates a credential:

1. **cPanel → FTP Accounts.** Create an account with directory
   `thebaselinefoundation.org` in the account's home folder and a generated password. cPanel pre-fills
   the directory with a folder under `public_html` — **replace it**; `public_html` is
   another site. Note the full username — cPanel qualifies it, e.g.
   `deploy@thebaselinefoundation.org`.
2. **GitHub → Settings → Environments → `production`.** The environment already exists:
   GitHub creates it automatically the first time a workflow names it, with **no branch
   restriction**. Open it, and under *Deployment branches and tags* choose *Selected
   branches and tags* and add `main`. **This rule is the control.** A branch runs its own
   copy of the workflow, so a check written in the workflow can be edited away on that
   branch; the workflow's own `main`-only conditions stop accidents, not a branch author.
3. Under that environment, add three **environment** secrets (not repository secrets):
   `CPANEL_FTP_HOST` (`premium71.web-hosting.com` — the server's own name, which its TLS
   certificate matches), `CPANEL_FTP_USER` (the full qualified username),
   `CPANEL_FTP_PASSWORD`.
4. **Actions → deploy the site → Run workflow**, and watch it go green end to end before
   trusting it.

Rotate by changing the sub-account password in cPanel and updating the one secret.
Nothing else depends on it.

The directory check means the deploy can only *update* a site that is already there: it
will not write into an empty document root. If the site ever has to be rebuilt from
nothing, upload once by hand (below), then let the workflow take over.

### If it fails

The workflow fails loudly rather than retrying blindly. A preflight failure means nothing
was uploaded and the live site is untouched. A verification failure means the upload may
have partly succeeded and the site is in an unknown state — the run summary records the
commit and the bundle digest, and the fix is to correct the cause and re-run, not to
re-run hoping.

To deploy by hand — the host down, the credential rotating, a workflow being debugged:

```bash
bash tools/build-site-bundle.sh /tmp/site
python3 tools/preflight-deploy.py /tmp/site      # same gate CI uses
# upload /tmp/site to the document root by whatever means
python3 tools/verify-deployment.py /tmp/site     # same check CI uses
```

The previous `index.html` from before automation is kept at
`_site-backups/` in the hosting account's home folder.

### What the deploy does not do

It does not delete. `mirror --reverse` uploads and overwrites, but a file removed from
this repository stays on the server until someone removes it by hand. That is deliberate:
cPanel keeps its own files in a document root — the certificate's `.well-known/acme-challenge/`,
`cgi-bin/`, `error_log` — and a mirror that deleted whatever it did not send would break
certificate renewal. The verifier checks every file in the bundle, so it does not see a file
left on the server that is no longer in it. The daily host file check does (`tools/host_files.py`): it notes one that is
unchanged since we published it, and fails on any other. When a page is retired from the repo, retire it from the server too.

### Certificate

Both addresses, `thebaselinefoundation.org` and `www.thebaselinefoundation.org`, are on one
Let's Encrypt certificate (free). It lasts 90 days and renews itself. The hosting's own
automatic certificates (cPanel AutoSSL) are not offered on this plan, and the host's free
certificate covered one address and lasted one year, so it was replaced on 2026-12-23.

- **What renews it.** [acme.sh](https://github.com/acmesh-official/acme.sh), installed in the
  hosting account (release 3.1.8, commit `b97f768`, cloned by that commit and checked before
  install). A cron job in the account runs it four times a day. It renews when Let's
  Encrypt suggests, about 30 days before expiry, proving control of the domain with a file
  under `.well-known/acme-challenge/` (which the deploy never touches), and installs the new
  certificate through cPanel's own interface (`cpanel_uapi` deploy hook). No password or
  API token is stored: it runs as the account itself.
- **What watches it.** The daily live site check (`site-check.yml`) connects to both
  addresses as a browser would and fails, opening an issue, if either certificate is
  rejected or has fewer than 21 days left. That leaves three weeks to fix it by hand.
- **Renewing by hand**, in cPanel → Terminal:
  `~/.acme.sh/acme.sh --renew -d thebaselinefoundation.org --ecc --force`. That renews and
  reinstalls it. If the domain or its `www` record moves off this host, renewal fails and
  the check says so.
- **If renewal fails:** check that both addresses still point at this host, that a file placed under
  `.well-known/acme-challenge/` can be opened from outside, and that the acme.sh cron job is still
  listed in cPanel → Cron Jobs.

## Restoring from backup (BL-CP-01)

The site holds no data of its own; everything it serves is built from this repository.
So the backup is the repository as published on GitHub: `main` and every tag there, with
their full history, as one git bundle file, kept **off GitHub** in the hosting account's
home folder under `_site-backups/` (outside every document root, so it is never served).
GitHub and every clone are further copies. If GitHub were lost, the bundle alone rebuilds
the site; if the host were lost, any copy does.

**Take a backup** after each release, on Linux (the script uses GNU `realpath` and `sha256sum`, and
the offline restore uses `unshare`):

```bash
bash tools/restore-rehearsal.sh backup /tmp/baseline-YYYY-MM-DD.bundle
```

It makes a fresh mirror of the published repository and bundles `main` and its tags from
that, so nothing local can enter it, and prints the commit and the file's SHA-256. The
bundle must be written outside the repository. Upload it to `_site-backups/` with cPanel's
File Manager. Keep the newest two bundles there and delete older ones. Record each
bundle's SHA-256 in the release's notes in this project as well as beside the file: a
checksum kept only next to the file it vouches for proves nothing if both are changed.

**Restore** (to rebuild the site, or to rehearse):

1. Download the bundle from `_site-backups/` and check its SHA-256 against the record.
2. With no network where possible:
   `unshare -rn bash tools/restore-rehearsal.sh restore <bundle> <empty-folder>`. It
   verifies the bundle, clones it, checks the clone's integrity, checks out `main`,
   builds the site, runs the deploy preflight, and prints the commit, the site's digest
   and a random **restore marker**, written into the site as `restore-marker.txt`; then
   it packs `site.zip`. The script comes from any copy of the repository, the bundle
   included.
3. Upload `site.zip` into an **empty document root of its own** with File Manager,
   extract it there, then **delete `site.zip`** from the server. This is the "upload once
   by hand" the deploy cannot do (see *One-time setup*).
4. Check the copy: on GitHub, *Actions → restore check → Run workflow* with
   `expect: restored`, the commit, the digest, the marker and the copy's address. It
   rebuilds the same commit from GitHub and requires the same digest; requires the marker
   at the copy (with no redirect) and absent from the live site, including the folder a
   subdomain gets by default inside it; then verifies the copy (redirects refused) and the
   live site byte for byte, with the current verifier whichever release was restored. The
   live-site step fails if `main` has been deployed again since the backup; take a new one.
   Without GitHub, `restore-rehearsal.sh verify <folder> <address>` checks the copy
   against the offline build from any machine that can reach it; it does not compare the
   build with GitHub's or prove the copy is not the live site.
   For a real restore onto the live address, *restore check* does not apply: it accepts only a copy
   on a subdomain. Use `restore-rehearsal.sh verify <folder> https://thebaselinefoundation.org`.
5. For a real restore, follow *One-time setup* to give the deploy a credential for the new
   document root and let the workflow take over. Delete `restore-marker.txt` from the
   server by hand: the deploy does not ship it, and does not delete files either.

**Rehearse** at least once a year, into a temporary subdomain whose document root is a new
folder directly in the hosting account's home folder, **not** inside the live site's
folder (cPanel may suggest one inside it; a copy there would be served as part of the
live site, and the check refuses it).

1. Take a backup, upload it to `_site-backups/`, then download it again and check its
   SHA-256: the restore must use the copy that was stored.
2. Restore it (step 2 above), keeping the whole transcript.
3. Create the subdomain and its folder, and wait for its certificate.
4. Run *restore check* with `expect: empty` and the values from the transcript. It passes
   only if the address serves neither the marker nor a home page: the folder starts empty.
5. Upload, extract and delete `site.zip`, then run *restore check* with
   `expect: restored`.
6. Record in `evidence/restore-test-YYYY-MM-DD.md`: the bundle file, its SHA-256 at
   creation and after download; the full restore transcript (bundle SHA-256, commit,
   digest, marker, `site.zip` SHA-256); the subdomain and its folder's path; both
   *restore check* runs with their links and results; who did each step and when; and
   the teardown. The transcript is what ties the checked copy to the backup: the workflow
   takes the digest and marker as typed.
7. Remove the subdomain and its folder.

## Repository

This is its own repository — `baseline-foundation/baseline`, under its own organization —
deliberately separate from any system it assesses. Baseline's premise is that the thing
grading the build is not the thing that built it; a crosswalk that shares a commit history
and an owner with an assessed codebase cannot make that claim. It is also the only way the
repository can ever be published, since history cannot be unmixed later.

The same argument applies to the account that holds it. A specification published from an
individual's handle asks a reader to trust a person; one published from an organization
asks them to trust a body that can outlive the person, take maintainers and be audited.

## Why not GitHub Pages

Pages would be simpler, and it was considered and declined. The site serves from the
domain as it always has; only the toolkit is served from GitHub. Moving the whole site
would mean a DNS cutover for no benefit the FTPS deploy does not already provide, and the
deploy is now automated either way.

The option stays open and costs nothing to take later: the workflow is in the repository and
the DNS records are below. If the cPanel account ever becomes the awkward part — another
malware-scanner false positive, a host migration — Pages is the fallback, and the
`build-site-bundle.sh` definition of what ships carries over unchanged.

## GitHub Pages setup, when that happens

This is the contingency plan's alternate site (`evidence/contingency-plan.md`): use it when the host
stays down past 12 hours. It publishes the same bundle the deploy builds, through the
`fallback rehearsal` workflow, which was rehearsed on 2026-12-28. **Do not choose *Deploy from a
branch*:** that would publish the whole repository, including the files *What is excluded* keeps
off the site. The DNS steps have never been carried out for real.

**Switch to it**

1. **Stop merging.** A merge starts a deploy to the host that is down.
2. **Settings → Pages →** Source: *GitHub Actions*. Then **Actions → fallback rehearsal → Run
   workflow** on `main`, and wait for it to pass. The copy is then at
   `https://baseline-foundation.github.io/baseline/`.
3. **Write down every DNS record as it is now**, at the registrar (Namecheap). Before this change,
   `@` and `www` are A records for the host, `198.54.125.250` when last recorded on 2026-12-23.
4. **Check the mail records before touching anything.** Leave MX and TXT records alone. If an MX
   record names `thebaselinefoundation.org` itself, moving that name also moves its mail, and
   `hello@` and `security@` stop working: point the MX record at a name that still resolves to the
   mail server first.
5. **Settings → Pages → Custom domain:** `thebaselinefoundation.org`, then Save. Do this before the
   DNS change. With *GitHub Actions* as the source, GitHub ignores the `CNAME` file in this
   repository, so the setting is the only thing that counts.
6. **Change DNS:**
   - `@`: replace the host's A record with four, `185.199.108.153`, `185.199.109.153`,
     `185.199.110.153` and `185.199.111.153`. Leave no other A or AAAA record on `@`: an extra one can
     stop GitHub issuing the certificate.
   - `www`: delete its A record, then add a CNAME to `baseline-foundation.github.io`.
7. **Wait for GitHub's certificate**, then tick **Enforce HTTPS**. Until it is issued, browsers that
   have visited before refuse the site and offer no way past, because the site asks for HTTPS
   only (HSTS) for a year.
8. Open both addresses. GitHub Pages cannot send the headers `.htaccess` sets, so the daily live
   site check will fail on them until the site is back on the host.

**Switch back**

1. Confirm the host is up and still holds the site, in cPanel's File Manager. If the files are gone,
   restore them first (*Restoring from backup*).
2. Put the DNS records back as written down in step 3: remove the four GitHub A records and the
   `www` CNAME, and restore the host's A record on both names.
3. When both addresses reach the host again, check the certificate. Renewal fails while the domain
   points elsewhere, so renew by hand if it has run out (*Certificate*).
4. **Actions → deploy the site → Run workflow**, then **live site check**. Both must pass.
5. **Settings → Pages:** remove the custom domain, then unpublish the site. A custom domain left on a
   site nobody watches is a way for it to be taken over.
6. Record what happened in `evidence/`, and correct these steps where they were wrong.

The repository moved from a personal account to the `baseline-foundation` organization on
2026-12-11, which is what the governance story needs: a specification that lives under one
person's handle is weaker in front of an assessor or a certification body. GitHub keeps a
redirect from the old path. If it ever moves again:

```bash
grep -rl 'github.com/baseline-foundation/baseline' . \
  | xargs sed -i 's|github.com/baseline-foundation/baseline|github.com/<org>/baseline|g'
```

## What is served where

| URL | File |
|---|---|
| `/` | `index.html` |
| `/pricing/` | `pricing/index.html` — the Current tier and the design-partner form |
| `/.well-known/baseline.json` | machine-readable index of everything below |
| `/spec/baseline-protocol-v0.1.md` | the Protocol |
| `/catalog/crosswalk.json`, `/catalog/upstream.json` | mappings and version pins |
| `/schema/*.schema.json` | check, artifact and crosswalk schemas |
| `/checks/` | rendered registry (`index.html`) plus each `chk-*.json` |
| `/brand/` | marks, contact sheet and usage rules |
| `/CHANGELOG.md`, `/ADOPTING.md`, `/README.md` | docs |

The toolkit (`tools/`) is not served from this site — see *What is excluded*. It is at
`github.com/baseline-foundation/baseline/tree/main/tools`.

Markdown files are served raw, not rendered — as `text/plain` via `.htaccess` on cPanel,
or because `.nojekyll` is set on GitHub Pages. That is the right trade: adopters fetching
`/spec/...md` get the source text. If you would rather they render, do it with a client-side
renderer rather than Jekyll, so `/.well-known/` and `/checks/*.json` keep serving.

## External connections (BL-SC-09)

The system has no network of its own: it is static files on a shared hosting account, built from a
GitHub repository. These are every connection from outside, each through its provider's managed
interface. Reviewed at each yearly policy review, and whenever one is added or removed.

| Connection | Who connects | How it is protected |
|---|---|---|
| The website, port 443 | anyone | HTTPS only (HTTP redirects), TLS 1.2 or higher, HSTS; checked daily by the live site check |
| The deploy, and the daily host file check | two GitHub Actions jobs, from `main` only | FTPS to an FTP account limited to the site's folder, credential held as a GitHub environment secret |
| Administration of the repository | the maintainer and the AI agents | GitHub over HTTPS, through GitHub's own sign-in and the Claude GitHub App |
| Administration of the hosting account | the maintainer | cPanel over HTTPS, the host's own sign-in |
| DNS | the registrar's name servers | managed at the registrar; changed only by the maintainer |
| Mail to `hello@` and `security@` | anyone | the host's mail service. **Exception:** mail between servers uses TLS when the sender offers it, which cannot be required of senders; anything sensitive should come through a private GitHub security advisory instead, as SECURITY.md says |

The Foundation runs no routing protocols and exchanges no control-plane traffic with any network;
those are the providers'. No VPN or remote device tunnels into the system, so there is no split
tunnelling to prevent, and no traffic is required to pass through a proxy. The design-partner form
sends nothing to a third party while `ENDPOINT` below is empty, which it is: it opens an email.

## What administrators must know about these privileges

| Privilege | Its weak point | What to do about it |
|---|---|---|
| Owner of the GitHub organization | can turn off the rule on `main`, so the rule cannot stop the owner | change a setting only on purpose; the audit log shows it |
| The hosting panel | reaches everything in the hosting account, not only this site | sign in only when needed, and sign out when finished |
| The registrar | can point the domain elsewhere, which no check inside the repository can prevent | two-factor sign-in; the daily live site check notices a changed site |
| The deploy's login | can write any file in the site's folder | it is held only in the `production` environment; if it may have leaked, change it and publish again |

## Wiring the design-partner form

`pricing/index.html` posts the form as JSON to one endpoint, set at the bottom of the
file:

```js
var ENDPOINT = "";                                  // set this
var CONTACT_EMAIL = "hello@thebaselinefoundation.org";
```

Leave `ENDPOINT` empty and the form opens a pre-filled email to `CONTACT_EMAIL` instead,
so the page works the moment it deploys. To collect submissions properly, create a form
at Formspree or Tally (both free at this volume) and paste its POST URL in. Any endpoint
that accepts a JSON body works; the payload is flat:

```json
{"email":"…","organization":"…","role":"…","boundaries":"…",
 "standards":"…","current_spend":"…","pain":"…","page":"/pricing/","submitted":"…"}
```

Also make sure `CONTACT_EMAIL` is a mailbox that exists before the page goes live.

## Keeping it current

- `.github/workflows/upstream-check.yml` runs monthly (and on demand), compares the
  pins in `catalog/upstream.json` against upstream releases, and opens a dated review
  issue. Sources without a machine-readable release feed get a manual-verification
  prompt rather than a silent pass.
- `.github/workflows/self-validate.yml` runs on every pull request and every push to
  `main`: parses every JSON file,
  checks that every crosswalk-referenced check exists, and runs the reference validator
  over this repository so the published tooling is always known to execute.
- `.github/workflows/release.yml` publishes the GitHub Release for the version in
  `VERSION` (tag `vX.Y.Z`, notes from `.github/releases/vX.Y.Z.md`) once the deploy of
  that version has succeeded. Releases are published by this workflow, not by hand, so
  the release page shows GitHub's bot rather than a person's account.
- After a review, update `verification.last_verified` in `catalog/upstream.json`, the
  version block in `index.html`, and `CHANGELOG.md`.

## Release checklist

- [ ] `python3 tools/baseline-validate.py --target . --fail-on never` runs clean
- [ ] every JSON file parses
- [ ] `catalog/upstream.json` verification date is current
- [ ] version strings agree: `VERSION`, `index.html` footer, `.well-known/baseline.json`,
      `crosswalk.json`, `CHANGELOG.md`
- [ ] no `github.com/baseline-foundation/baseline` placeholders remain
- [ ] release notes written at `.github/releases/vX.Y.Z.md` (no personal names); the
      release workflow publishes them after the deploy succeeds
