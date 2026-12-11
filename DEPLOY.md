# Deploying this repository as thebaselinefoundation.org

The site and the adoption kit are the same repository, so publishing the site publishes
the files. GitHub Pages serves every path in this repo verbatim — `.nojekyll` is
present, so nothing is transformed or hidden.

## Repository

This is its own repository — `aorly22/baseline` — deliberately separate from any system it
assesses. Baseline's premise is that the thing grading the build is not the thing that
built it; a crosswalk that shares a commit history and an owner with an assessed codebase
cannot make that claim. It is also the only way the repository can ever be published,
since history cannot be unmixed later.

## While the repository is private

GitHub Pages serves a custom domain from a private repository only on a paid plan
(Pro, Team or Enterprise). On a free account, publishing `thebaselinefoundation.org` from
this repository requires making it public. Until then the repository is the source of
truth and the site is deployed however it is deployed today — pushing here does not change
the live site by itself.

Everything else in this repository works while private: adopters with access can clone it,
the workflows run, and the self-test and OSCAL validation gate every push.

## One-time setup

1. Create the repository (`baseline`) and push this tree to the default branch.
2. **Settings → Pages →** Source: *Deploy from a branch*, branch `main`, folder `/`.
3. **Settings → Pages → Custom domain:** `thebaselinefoundation.org`. The `CNAME` file
   in this repo already holds that value. Tick **Enforce HTTPS** once the certificate
   issues.
4. DNS at your registrar:
   - Apex `thebaselinefoundation.org` → four A records: `185.199.108.153`,
     `185.199.109.153`, `185.199.110.153`, `185.199.111.153`
     (and the matching AAAA records if you want IPv6)
   - `www` → CNAME to `<org>.github.io`
5. If the repository later moves to an organization — recommended before approaching an
   assessor or a certification body, since the governance story is weaker when the
   specification lives under a personal account — GitHub keeps redirects on transfer, but
   update the URLs anyway:

```bash
grep -rl 'github.com/aorly22/baseline' . | xargs sed -i 's|github.com/aorly22/baseline|github.com/<org>/baseline|g'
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

Markdown files are served raw, not rendered, because `.nojekyll` is set. That is the
right trade: adopters fetching `/spec/...md` get the source text. If you would rather
they render, remove `.nojekyll` and add Jekyll front matter — but check that
`/.well-known/` and `/checks/*.json` still serve afterwards.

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
- [ ] no `github.com/aorly22/baseline` placeholders remain
