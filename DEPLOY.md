# Deploying this repository as thebaselinefoundation.org

The site and the adoption kit are the same repository, so publishing the site publishes
the files. Every path in this repo is served verbatim; nothing is transformed or hidden.

## Where it is hosted today

`thebaselinefoundation.org` runs on **Namecheap shared hosting (cPanel)**, not GitHub
Pages.

| | |
|---|---|
| cPanel | `https://thebaselinefoundation.org:2083/` (server `premium71.web-hosting.com`) |
| Account | `orlictyo` — the same account hosts orlinsky.com and several other domains |
| Document root | `/home/orlictyo/thebaselinefoundation.org` |
| Deploy method | manual: zip this tree, upload, extract |

`public_html` on that account is **orlinsky.com**, a different site. Never deploy there.

**Pushing to GitHub does not change the live site.** Nothing connects the repository to
the host. If the live site ever looks older than the repo, this is why — the last deploy
simply hasn't happened yet.

### The deploy

```bash
cd <repo>
zip -r -q /tmp/baseline-site-deploy.zip . \
  -x '.github/*' -x '.git/*' -x '.gitignore' -x '.nojekyll' -x 'CNAME' \
  -x 'DEPLOY.md' -x '*__pycache__*' -x '*.pyc' -x '.DS_Store'
```

Then in cPanel: **File Manager → `/home/orlictyo/thebaselinefoundation.org` → Upload →
Extract into the same directory → delete the zip.** Extracting overwrites in place; it
does *not* remove files deleted from the repo, so retire those by hand. The previous
`index.html` is kept at `/home/orlictyo/_site-backups/`.

`.htaccess` ships with the repo and must land in the document root. Without it Apache
serves `.md`, `.py` and `.sh` as `application/octet-stream`, so every Adopt link
downloads a file instead of showing the text.

## Repository

This is its own repository — `baseline-foundation/baseline`, under its own organization —
deliberately separate from any system it assesses. Baseline's premise is that the thing
grading the build is not the thing that built it; a crosswalk that shares a commit history
and an owner with an assessed codebase cannot make that claim. It is also the only way the
repository can ever be published, since history cannot be unmixed later.

The same argument applies to the account that holds it. A specification published from an
individual's handle asks a reader to trust a person; one published from an organization
asks them to trust a body that can outlive the person, take maintainers and be audited.

## Moving to automatic deploys

GitHub Pages serves a custom domain from a private repository only on a paid plan
(Pro, Team or Enterprise). Either making `baseline-foundation/baseline` public or upgrading the plan
ends the manual cPanel step: every push would then publish itself, and the repo and the
site could not drift apart. That is the right end state; the cPanel path above is what
holds while the repository is private on a free plan.

Note that while the repository is private, the `github.com/baseline-foundation/baseline` link on the
live site 404s for everyone except collaborators.

Everything else in this repository works while private: adopters with access can clone it,
the workflows run, and the self-test and OSCAL validation gate every push.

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
