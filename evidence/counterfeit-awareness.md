# Counterfeit awareness — training module

For everyone with access to the Baseline Foundation's system. Read on taking up access and every year after (BL-SR-02, BL-AT-01).

## Where counterfeits come from

- **Hardware** bought from marketplaces, auctions or unknown resellers: refurbished units sold as new,
  cloned parts, devices with altered firmware.
- **Software** from look-alike sites, mirrors or app stores that are not the publisher's own.
- **Packages** with names one letter off a real one (typosquatting), takeovers of abandoned packages, and
  dependencies that suddenly change owner or add install scripts.
- **Actions and images** referenced by a moving tag rather than a fixed commit or digest.

## How to tell

- Buy from the maker or a seller the maker lists as authorized. Check the serial number with the maker
  (Apple's coverage check, for example) and look for broken seals or mismatched packaging.
- Download software from the publisher's own site or store; check its signature (macOS shows whether an
  app is signed and notarized) or its published hash.
- For packages: check the exact name, the maintainer and the download count before adding one; the
  Foundation pins what it installs by hash, so a substituted package fails to install.
- For workflows: actions are pinned to a full commit hash, never a tag.

## What to do if something looks wrong

Stop using it. Do not connect the device or install the package. Record it as a security event in
`evidence/security-events.json`, tell the seller or the registry (for packages, report to PyPI, npm or
GitHub), and replace it from a trusted source.
