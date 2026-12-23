# Restore rehearsal — 2026-12-23

**Control:** BL-CP-01 (backups exist and restoration has been tested)
**Procedure:** DEPLOY.md, "Restoring from backup" (as merged in commit `1941997`)
**Result:** the published site was restored from its off-GitHub backup, with no network,
into an empty document root of its own, and verified byte for byte against both GitHub
and the live site. Passed.

## Who did what

| Step | Done by | Where |
|---|---|---|
| Backup, upload, restore, checks, teardown | Claude (AI assistant), acting for the maintainer | Its cloud workspace; the maintainer's signed-in GitHub, Namecheap and cPanel sessions |
| Approval to run the rehearsal; merge of the procedure (PR #14) | Maintainer | GitHub |
| Attestation of the result | Maintainer | `attestations/chk-restore-test-evidence.json` |

The maintainer typed no credential for any step and Claude was given none: cPanel was
opened through the maintainer's Namecheap sign-in.

## 1. Backup

12:46 UTC. `bash tools/restore-rehearsal.sh backup baseline-2026-12-23.bundle`

```
backup: baseline-2026-12-23.bundle
  source  https://github.com/baseline-foundation/baseline
  main    1941997ce98ef6eb4b955306c4b46014cc95d16f (v0.8.2-4-g1941997)
  tags    5
  sha256  e229d9cad6f184faa8c7c77d32cbf8df6eb1820353d61b1815efab2df0a04036
```

1,680,376 bytes, made from a fresh mirror of the published repository.

## 2. Stored off GitHub, and read back

Uploaded with cPanel File Manager to `_site-backups/baseline-2026-12-23.bundle` in the
hosting account's home folder (outside every document root; not served). Read back from
the server: 1,680,376 bytes, SHA-256
`e229d9cad6f184faa8c7c77d32cbf8df6eb1820353d61b1815efab2df0a04036`, identical to the file
restored below. The stored copy is kept as the current backup.

## 3. Restore, with no network

12:47 UTC, run from `/` under `unshare -rn` (a network namespace with no interfaces; a
request to github.com from inside it failed):

```
restore: bundle baseline-2026-12-23.bundle
  sha256  e229d9cad6f184faa8c7c77d32cbf8df6eb1820353d61b1815efab2df0a04036
baseline-2026-12-23.bundle is okay
  restored main = 1941997ce98ef6eb4b955306c4b46014cc95d16f
bundle: 122 files, 2448K
  site digest 4a1c341be8838d88caa0d50c4ef765646fe5b247ae66965f99d6a2ae0b45f265
  marker      3526c04c01c871a16ae1162d66426eb3
  upload file site.zip, sha256 5dde6196d4307d3fe539e459eba5ea4b77857e2154a82d4751c8c73b77c79f5f
```

The bundle was verified, cloned and integrity-checked (`git fsck --full`); the site was
built and passed the deploy preflight.

## 4. An empty document root of its own

- Subdomain `restore-test.thebaselinefoundation.org` created in cPanel, "share document
  root" unticked, document root a **new folder directly in the hosting account's home
  folder**, named after the subdomain — not inside the live site's folder.
- The domain's DNS is served by the registrar, so an A record `restore-test` →
  `198.54.125.250` (the address the site's own `@` and `www` records use) was added there.
  It resolved within 30 seconds.
- A free certificate for the subdomain was issued by the host (domain validated).
- **Before the upload** — *restore check* run #1, `expect: empty`, passed:
  https://github.com/baseline-foundation/baseline/actions/runs/51339780175

  ```
  restore-marker.txt: 404
  index.html: 404
  the copy's address serves neither the marker nor a home page: its document root starts empty
  ```

## 5. Upload

`site.zip` uploaded into the new folder with cPanel File Manager. Read back from the
server before extracting: 810,853 bytes, SHA-256
`5dde6196d4307d3fe539e459eba5ea4b77857e2154a82d4751c8c73b77c79f5f`, identical. Extracted
in place, then `site.zip` deleted from the server.

## 6. Verified

*restore check* run #2, `expect: restored`, passed:
https://github.com/baseline-foundation/baseline/actions/runs/51340273727

```
built from GitHub: 4a1c341be8838d88caa0d50c4ef765646fe5b247ae66965f99d6a2ae0b45f265
restored offline:  4a1c341be8838d88caa0d50c4ef765646fe5b247ae66965f99d6a2ae0b45f265
https://thebaselinefoundation.org/restore-marker.txt: 404
https://thebaselinefoundation.org/restore-test/restore-marker.txt: 404
marker found at the copy, and nowhere on the live site
deployment verified: 121 files byte-for-byte, 9 media types, 64 paths confirmed absent — 194 checks against https://restore-test.thebaselinefoundation.org
deployment verified: 121 files byte-for-byte, 9 media types, 64 paths confirmed absent — 194 checks against https://thebaselinefoundation.org
```

What this shows:

- The backup reproduced exactly what GitHub holds for that commit (same digest).
- The checked copy is the upload, in a document root of its own: the marker written by
  this restore was served there with no redirect, and nowhere on the live site.
- The restored copy is a complete, usable copy of the site: every published file
  byte-for-byte, with the right media types, the toolkit and private files absent, and
  no redirects allowed.
- It is the same site as the live one.

The site's 122nd file, `.htaccess`, is never served, by design. The site holds no data of
its own beyond these files, so this is a restore of everything the site has.

## 7. Teardown

About 13:10 UTC, after run #2: the subdomain was removed in cPanel, its folder moved to the
account's trash, and the `restore-test` DNS record deleted. The DNS zone again holds only
`@` and `www`. The backup in `_site-backups/` stays.

## Found along the way

- The live site's certificate does not cover `www.thebaselinefoundation.org`, so that
  address gives a certificate warning. Not part of this control; logged for the
  maintainer.
- The site bundle publishes `.bandit` and `.shellcheckrc` (analyser settings, nothing
  sensitive). They belong to the toolkit, not the site; to be excluded in the next change
  to the bundle.

## Next rehearsal

Due by 2027-12-23, or after any change to how the site is built or hosted.
