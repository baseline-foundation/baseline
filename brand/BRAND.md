# The Baseline verification marks

The marks say something factual about a system: that it was evidenced against the
Baseline crosswalk, and at which tier. They are the one part of Baseline that is **not**
openly licensed, because a mark that anyone may apply to anything says nothing.

## The two marks

| Mark | Means | Who may use it |
|---|---|---|
| **One green check, "Baseline Self-run"** — `baseline-self-run` | The Attested tier: built and validated with a conforming implementation, self-run and self-reported. It claims no independence | Any organization that has run the validator over its own declared boundary and publishes the resulting artifact |
| **Green + bronze check, "Baseline Verified — Certified"** — `baseline-verified-certified` | Executed and reported by an independent operator, with assessor sign-off where a standard legally requires it | Only on issue through Baseline Cloud and the Partner Network. Cannot be self-issued |

Using the two-check mark for a self-run result misstates who controlled execution. That
is the one misuse the Foundation will act on.

The self-run mark was named "Baseline Verified — Attested" until release 0.24.1. It was renamed
because "Verified" suggested that someone other than the organization had checked the result.
Its old files are withdrawn; use the `baseline-self-run` files.

## Files

| | Light surfaces | Dark surfaces |
|---|---|---|
| Self-run icon | `baseline-self-run.svg` | `baseline-self-run-on-dark.svg` |
| Certified icon | `baseline-verified-certified.svg` | `baseline-verified-certified-on-dark.svg` |
| Lockups | `*-lockup.svg` | `*-on-dark-lockup.svg` |
| Raster | `*-512/256/128/64.png`, `*-lockup-1200.png` — transparent | |

Prefer the SVG everywhere on screen: the letterforms are outlined, so no font is
required and the mark stays crisp at any size. Use the PNGs only where SVG is not
accepted.

## Rules

- **Minimum size** 24px wide. Below that the check stops reading.
- **Clear space** at least ¼ of the mark's width on all sides.
- **Do not** recolor, restroke, re-proportion, rotate, add effects to, or separate the
  check from the ring. Do not place the light mark on a dark field — use the dark file.
- **Do not** combine the mark with another organization's logo in a way that suggests
  joint issuance.
- Link the mark to the artifact it refers to, or to
  <https://thebaselinefoundation.org>, so a reader can check the claim.
- Alt text: `Baseline Self-run` or `Baseline Verified — Certified`.

## Colors

| Token | Hex | Use |
|---|---|---|
| Ink | `#161D2B` | Letterform on light |
| Cream | `#F7F4ED` | Letterform on dark |
| Verified green | `#1E6B4B` | Check and ring, light surfaces |
| Verified green (dark) | `#2E8C61` | Check and ring, dark surfaces |
| Assessor bronze | `#A9782A` | Second check, Certified, light |
| Assessor bronze (dark) | `#C2913C` | Second check, Certified, dark |
| Ring, attested | `#D3CFC5` / `#4A5364` | Light / dark |

## Embedding

```html
<a href="https://thebaselinefoundation.org">
  <img src="baseline-self-run.svg" width="48" height="48"
       alt="Baseline Self-run">
</a>
```

## What the marks do not mean

Neither mark is a certification against NIST, ISO, AICPA, HHS or any other body, and
neither asserts compliance with a standard. Baseline is not an accreditation body. The
marks say the system was evidenced against the Baseline crosswalk at the stated tier —
nothing more.
