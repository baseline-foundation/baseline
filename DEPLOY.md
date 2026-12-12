# Deploying this repository as thebaselinefoundation.org

The site and the adoption kit are the same repository, so publishing the site publishes
the files. Every path in this repo is served verbatim; nothing is transformed or hidden.

## Where it is hosted, and how it is published

`thebaselinefoundation.org` runs on **Namecheap shared hosting (cPanel)**, not GitHub
Pages. **Publishing is automated:** a push to `main` deploys the site, gated on four
checks. Nobody is in the loop, so the gates are the loop.

| | |
|---|---|
| cPanel | `https://thebaselinefoundation.org:2083/` (server `premium71.web-hosting.com`) |
| Account | `orlictyo` — the same account hosts orlinsky.com and several other domains |
| Document root | `/home/orlictyo/thebaselinefoundation.org` |
| Deploy | `.github/workflows/deploy.yml`, on push to `main` |
| Credential | a cPanel **FTP sub-account** scoped to the document root, in the `production` environment |

`public_html` on that account is **orlinsky.com**, a different site. The sub-account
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

Validation installs compliance-trestle and its dependency tree from PyPI, unpinned. Any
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
   anything credential-shaped *in a file of any type*, any file named like a key
   (`.pem`, `.key`, `.env`, `id_rsa`…), that is missing `.htaccess` or the entry point,
   that includes `tools/` or `.github/`, or whose version strings disagree. There is no
   warning level: a gate that can be ignored is not a gate. A credential published to a
   public web root cannot be unpublished, because it has already been fetched.
3. **Same bundle.** The publish job's digest must equal the validate job's.
4. **Right directory.** Before writing anything, the publish job reads
   `.well-known/baseline.json` through the FTP account and checks it names Baseline
   Foundation and this site. cPanel defaults a new FTP account to a folder under
   `public_html`, which on this hosting account is **orlinsky.com**; one wrong field would
   otherwise mirror Baseline over another live site. If the account reaches anything
   else, the run stops having written nothing.
5. **Explicit FTPS with no downgrade.** `ftp://` with `ftp:ssl-force` (AUTH TLS on port
   21; cPanel does not support implicit FTPS on 990), `ssl-protect-data` encrypts the
   data channel too, `ssl:verify-certificate` refuses an unverified peer. The password
   reaches lftp through `LFTP_PASSWORD`, so it never appears in a command line or the
   process table.
6. **The live site is verified** (`tools/verify-deployment.py`): the published files are
   fetched back and compared byte-for-byte with what was sent, media types are checked so
   a missing `.htaccess` is caught, and `tools/` is confirmed *absent* — where "could not
   reach it" counts as a failure, not as absent. A deploy that reports success because
   the upload did not error has checked the transport, not the result.

Every one of these is held by `tools/selftest_deploy.py`, which runs on every push and
fails if any is removed. Each of its checks was mutation-tested: break the line, watch
the self-test fail.

### What is excluded, and why

`tools/build-site-bundle.sh` is the single definition, used by CI and by hand so the two
cannot drift. `tools/` is excluded because the check scripts contain the literal
credential patterns they hunt for, and the host's upload scanner treats them as malware —
it quarantined an upload once already. The toolkit is served from GitHub instead, and
`.well-known/baseline.json` points there.

### One-time setup

Done once, by a person, because it creates a credential:

1. **cPanel → FTP Accounts.** Create an account with directory
   `/home/orlictyo/thebaselinefoundation.org` and a generated password. cPanel pre-fills
   the directory with a folder under `public_html` — **replace it**; `public_html` is
   orlinsky.com. Note the full username — cPanel qualifies it, e.g.
   `deploy@thebaselinefoundation.org`.
2. **GitHub → Settings → Environments → `production`.** The environment already exists:
   GitHub creates it automatically the first time a workflow names it, with **no branch
   restriction**. Open it, and under *Deployment branches and tags* choose *Selected
   branches and tags* and add `main`. The workflow also refuses other refs itself, but
   this is what stops the credential being handed to anything else.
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
`/home/orlictyo/_site-backups/`.

### What the deploy does not do

It does not delete. `mirror --reverse` uploads and overwrites, but a file removed from
this repository stays on the server until someone removes it by hand. That is deliberate:
cPanel keeps its own files in a document root — AutoSSL's `.well-known/acme-challenge/`,
`cgi-bin/`, `error_log` — and a mirror that deleted whatever it did not send would break
certificate renewal. The verifier checks named files, so a stale file elsewhere is not
caught. When a page is retired from the repo, retire it from the server too.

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

The option stays open and costs nothing to take later: `CNAME` is in the repository and
the A records are below. If the cPanel account ever becomes the awkward part — another
malware-scanner false positive, a host migration — Pages is the fallback, and the
`build-site-bundle.sh` definition of what ships carries over unchanged.

## GitHub Pages setup, when that happens

1. Create the repository (`baseline`) and push this tree to the default branch.
2. **Settings → Pages →** Source: *Deploy from a branch*, branch `main`, folder `/`.
3. **Settings → Pages → Custom domain:** `thebaselinefoundation.org`. The `CNAME` file
   in this repo already holds that value. Tick **Enforce HTTPS** once the certificate
   issues.
4. DNS at your registrar (Namecheap — the apex currently points at the cPanel server, so
   this is the cutover):
   - Apex `thebaselinefoundation.org` → four A records: `185.199.108.153`,
     `185.199.109.153`, `185.199.110.153`, `185.199.111.153`
     (and the matching AAAA records if you want IPv6)
   - `www` → CNAME to `baseline-foundation.github.io`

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
| `/tools/baseline-validate.py` | reference validator |
| `/brand/` | marks, contact sheet and usage rules |
| `/CHANGELOG.md`, `/ADOPTING.md`, `/README.md` | docs |

Markdown files are served raw, not rendered — as `text/plain` via `.htaccess` on cPanel,
or because `.nojekyll` is set on GitHub Pages. That is the right trade: adopters fetching
`/spec/...md` get the source text. If you would rather they render, do it with a client-side
renderer rather than Jekyll, so `/.well-known/` and `/checks/*.json` keep serving.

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
- `.github/workflows/self-validate.yml` runs on every push: parses every JSON file,
  checks that every crosswalk-referenced check exists, and runs the reference validator
  over this repository so the published tooling is always known to execute.
- After a review, update `verification.last_verified` in `catalog/upstream.json`, the
  version block in `index.html`, and `CHANGELOG.md`.

## Release checklist

- [ ] `python3 tools/baseline-validate.py --target . --fail-on never` runs clean
- [ ] every JSON file parses
- [ ] `catalog/upstream.json` verification date is current
- [ ] version strings agree: `VERSION`, `index.html` footer, `.well-known/baseline.json`,
      `crosswalk.json`, `CHANGELOG.md`
- [ ] no `github.com/baseline-foundation/baseline` placeholders remain
