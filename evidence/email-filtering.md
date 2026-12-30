# Email filtering — the Baseline Foundation's system

Approved 2026-12-30 by the Maintainer, after a look at the hosting panel that day · Reviewed every 12 months (BL-SI-04)

- **Mail coming in** is filtered twice: by the hosting provider's own spam service before delivery, and
  by Apache SpamAssassin, which is on for the hosting account. Suspected spam goes to a separate folder
  to be looked at. Nothing is deleted automatically.
- **Mail going out** passes the provider's spam service, as the provider's documentation says
  (<https://www.namecheap.com/support/knowledgebase/article.aspx/10560/22/shared-hosting-plans-comparison/>).
- **Updates** are the provider's. The panel's software updates SpamAssassin's rules every day unless
  the provider changes that setting
  (<https://docs.cpanel.net/knowledge-base/cpanel-product/the-cpanel-update-configuration-file-cpupdate-conf/>).
