# AI suppliers — the Baseline Foundation's system

Approved 2026-12-28 by the Maintainer · Reviewed with AI-USE.md, and whenever a supplier's terms change (BL-AI-06)

## Classification and terms

| Supplier | What it provides | Classification | Terms that apply | Retention | Is the Foundation's data used to train models? |
|---|---|---|---|---|---|
| Anthropic | Claude, used by the development and review agents (`ai-inventory.json`) | subservice organization, **carved out**: the Foundation relies on Anthropic's own controls and does not include them in its assessment | Anthropic's Consumer Terms and Privacy Policy for a Pro/Max plan, accepted rather than signed: no separate contract or data processing agreement | up to 30 days in Anthropic's back-end storage, because the model-training setting is off; longer only for chats flagged by its safety classifiers, under its policy | **No.** The "Help improve Claude" setting is off, confirmed by the maintainer on 2026-12-28 |

The consumer terms, not Anthropic's Commercial Terms, apply because the agents work under the
maintainer's personal plan. If the Foundation moves to a Team, Enterprise or API account, this table
is updated and the commercial terms recorded instead.

## Controls for its risks

| Risk | Control |
|---|---|
| The model produces something false | an independent review agent checks every change; the maintainer merges; no model decides a result (AI-USE.md section 3) |
| Private material reaches the supplier | the agents see the public repository and drafts the maintainer shares; no credentials; the training setting is off |
| The supplier changes its terms | reviewed with AI-USE.md and when Anthropic announces a change; this record is updated before use continues |

**Monitoring in use:** every change the agents make is reviewed before merge, and the self-test and
validator run on every change, so a fault in the agents' work is caught as part of the Foundation's
regular checks.

**Contingency:** if Claude is unavailable, or Anthropic has an incident, the agents' work pauses. Nothing
in production depends on it: the site, the validator and the checks run without any model. An incident
at Anthropic that could touch the Foundation's material is recorded as a security event.
