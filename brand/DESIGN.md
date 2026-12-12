# DESIGN — AccessProof for WooCommerce

Identity system for the free WordPress.org plugin, web grader, and paid
monitoring/evidence tiers. Inherits `~/workspace/BRAND_STANDARD.md` (OmniLertLab
family) and the claim rules in `../SPEC.md` / `../DECISIONS.md`. Locked
2026-12-12; accent status **proposed** until first assets ship publicly, then
record as locked in the Brand Standard §4.1 registry (parent agent owns that
file — this worker does not edit it).

## 1. Identity idea

**Shield + proof tick.** The mark reuses the OmniLertLab master Shield
construction exactly — white arch/dome (reads as shield + bell + the "O" of
Omni) with a chevron-notched base on an obsidian field — and swaps the centre
signal dot for one domain primitive, per Brand Standard §4.1: a **checkmark
tick** in the product accent. Shield = protection/baseline; tick = proof,
evidence, "checked on this date". That is the product in one glyph: not a
promise of compliance, a dated record of what was checked.

Construction (256-unit grid, whole units, one stroke width):

- Canvas: rounded square, radius 57.6 (22.5%), obsidian `#0B0D12`.
- Shield band: outer arch radius 72 centred (128, 124), sides at x=56/200,
  base points (84, 208) / (172, 208), centre notch (128, 184); inner arch
  radius 44, inner notch (128, 152). Band ≈28 units thick.
- Tick: polyline (105, 133) → (122, 150) → (153, 110), stroke 17, round caps
  and joins, accent colour. No text, no letters, no gradients, no filters.
- Clear space: one tick-stroke width (≈17 units at 256) on all sides.
  Minimum size 16px; at 32px the shield reads first and the tick is a blue
  accent mark inside it — acceptable per the master Shield 32px precedent,
  re-check on first rendered PNG export (see §7).

## 2. Product accent — Proof Blue

**`#2F7DFF` (dark surfaces) / `#1D4ED8` (light surfaces and filled buttons).**

Rationale:

- **Domain-authentic:** blue is the established colour of accessibility
  signage and of EU institutional identity — instantly legible to a merchant
  worried about the European Accessibility Act, without borrowing any
  regulator's actual insignia.
- **Family-distinct:** the registry already holds emerald (studio), amber,
  sky `#38BDF8`, violet, gold, indigo. Proof Blue is a deeper, more saturated
  blue than Domain Trust's sky and clearly separate from Metaculus indigo and
  WooCommerce's own purple (which we must not imitate — no implied
  endorsement).
- **Trust, not alarm:** competitors in this space lean on fear (fines,
  lawsuits). Blue + evidence language positions AccessProof as the calm,
  record-keeping option. Red/amber are reserved for findings severity only.
- **Accessible by measurement** (contrast computed 2026-12-12):
  `#2F7DFF` on obsidian `#0B0D12` = **5.09:1** (AA normal text);
  `#1D4ED8` on white = **6.70:1**; white on `#1D4ED8` = **6.70:1** (filled
  buttons). `#2F7DFF` on white is only 3.82:1 — **never** use it for body
  text or small labels on light surfaces; use `#1D4ED8` there.

## 3. Colour tokens

### Dark (landing, grader, banners — default brand surface)

| Token | HEX | Use | Contrast |
|---|---|---|---|
| `--ap-bg` | `#0B0D12` | Page/canvas (obsidian, family) | — |
| `--ap-surface` | `#12151C` | Cards, raised panels | — |
| `--ap-edge` | `#1A1F29` | Borders, hairlines | — |
| `--ap-ink` | `#FFFFFF` | Primary text/geometry | 19.43:1 on bg |
| `--ap-muted` | `#8A93A6` | Secondary text | 6.30:1 on bg |
| `--ap-accent` | `#2F7DFF` | Tick, links, highlights, focus ring | 5.09:1 on bg |
| `--ap-accent-soft` | `#12233F` | Accent-tinted panel bg (pair with `#7FB0FF` text, 8.84:1 on obsidian) | — |
| `--ap-pass` | `#10B981` | "Detected / present" status | 7.66:1 on bg |
| `--ap-warn` | `#F59E0B` | "Needs review" status | 9.05:1 on bg |
| `--ap-fail` | `#F87171` | "Not detected / missing" status | 7.03:1 on bg |

### Light (wp-admin screens, evidence-pack PDFs, print)

wp-admin is a light surface — the plugin UI must look native there, not like a
dark landing page pasted in. Evidence packs are documents merchants may hand
to a third party: light, printable, boring in the best way.

| Token | HEX | Use | Contrast |
|---|---|---|---|
| `--ap-l-bg` | `#FFFFFF` | Page | — |
| `--ap-l-surface` | `#F6F8FB` | Panels, table stripes | — |
| `--ap-l-edge` | `#D9DEE7` | Borders | — |
| `--ap-l-ink` | `#0B0D12` | Primary text | 19.43:1 |
| `--ap-l-muted` | `#5B6472` | Secondary text | 5.98:1 |
| `--ap-l-accent` | `#1D4ED8` | Links, buttons (white text on it: 6.70:1), tick on light | 6.70:1 |
| `--ap-l-accent-soft` | `#E3EDFF` | Tinted panel bg (pair with `#1D4ED8` text) | — |
| `--ap-l-pass` | `#047857` | Present status | 5.48:1 |
| `--ap-l-warn` | `#B45309` | Needs-review status | 5.02:1 |
| `--ap-l-fail` | `#B91C1C` | Missing status | 6.47:1 |

### Status colour rules (non-negotiable for an accessibility product)

1. **Never colour alone.** Every status pairs colour + icon shape + text label
   ("✓ Present", "! Needs review", "✕ Not detected"). A merchant with colour
   vision deficiency gets the same information.
2. Status words describe **detection**, not legality: present / not detected
   in scanned pages / needs manual review. Never "pass = compliant" or
   "fail = violation" (see COPY.md language bank).
3. The grader score is a **baseline score**, shown with its coverage line
   (pages scanned, date, checks run) in the same visual block — never a bare
   number, never a letter grade implying certification.

## 4. Typography

Family rule: tight grotesque, tabular numbers for data.

- **Stack:** `Inter, "Segoe UI", Roboto, Helvetica, Arial, sans-serif`
  (system fallbacks so wp-admin and the Worker need no webfont payload;
  self-host Inter on the landing only if it stays $0 and fast).
- **Mono:** `"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace`
  for SKUs, URLs, scan IDs, code, and evidence-pack hashes.
- **Numbers:** `font-variant-numeric: tabular-nums` everywhere a count, score,
  price, or date appears. Prices always with currency and period (`$29/mo`).

| Role | Size / line-height | Weight | Tracking |
|---|---|---|---|
| Display (landing H1) | 48 / 1.05 (clamp 34–56) | 700 | −0.02em |
| H2 | 32 / 1.15 | 700 | −0.015em |
| H3 | 22 / 1.25 | 600 | −0.01em |
| Body | 17 / 1.55 | 400 | 0 |
| Small / caption | 14 / 1.5 | 400 | 0 |
| Micro / legal footer | 12.5 / 1.5 | 400 | 0 |
| Score numeral | 64 / 1.0 tabular | 700 | −0.02em |
| wp-admin UI | inherit WP admin (13–14px), headings 600 | — | 0 |

Wordmark: set type next to the mark, never inside it — "Access" in ink +
"Proof" in accent, 700 weight, −1 tracking; descriptor "for WooCommerce" in
muted regular beneath/beside. Lockups supplied in `logo/`.

## 5. Layout & component cues (for Worker + plugin builders)

- **Landing/grader:** obsidian, one column, max-width 1080px, generous
  whitespace, hairline `--ap-edge` dividers. The grader input is the hero —
  URL field + button above the fold, no signup wall. Result block: score
  numeral, coverage line, top findings as status rows, dated report link,
  badge preview. No stock photos, no purple gradients, no fake dashboards.
- **Findings rows:** status icon + label, plain-English finding, affected
  count (tabular), "why it matters" one-liner, fix action. Severity order,
  not alphabetical.
- **Buttons:** filled `#1D4ED8` (light) / accent outline or filled with white
  text checked at 6.70:1 (dark: use `#1D4ED8` fill too — `#2F7DFF` fill with
  white text is 3.82:1, large-text only). Focus ring: 2px accent offset 2px,
  visible on both themes. Touch targets ≥44px.
- **Motion:** minimal and purposeful — scan progress, result reveal. Respect
  `prefers-reduced-motion`. No parallax, no autoplaying video on landing.
- **Plugin admin:** native WP components/tables, light tokens, accent used
  sparingly (primary action, status). It should feel like WooCommerce grew a
  careful new screen, not like an embedded ad. Upsell, if any, is one quiet
  panel — WP.org reviewers and merchants both punish nagware.
- **Evidence pack:** light, A4-friendly, cover page with mark + store + date
  range, findings/fixes/statement version/scan history/manual-review items,
  footer claim line on every page.

## 6. Voice

Precise, minimal, evidence-first (family voice), tuned for a non-technical
merchant who is anxious about a law they half-understand:

- Calm, not fear-selling. State what was checked, what was found, what to do
  next. Enforcement facts may be cited with sources (DECISIONS.md evidence)
  but never as a threat aimed at the reader.
- Plain words first, standard second: "product images with no alt text
  (WCAG 1.1.1)" — not the reverse.
- Short sentences. No superlatives, no "revolutionary", no "effortless
  compliance". Numbers only when measured and dated.
- British English for EU/UK-facing copy ("optimise" sparingly; prefer plain
  verbs). Currency: USD pricing per SPEC; enforcement examples in EUR as
  sourced.
- Every surface carries the footer: **"Continuous technical baseline
  monitoring. Not legal advice or a legal audit."** plus public contact
  `hi@omnilert.tech` and entity "Mehraban Hamavandy (trading as
  OmniLertLab), London, United Kingdom" where a legal identity is required.
  Never publish `omnilertlab@gmail.com`.

## 7. Asset inventory (`brand/logo/`)

All SVG, vector-first, no embedded rasters/filters. Text-bearing files
(lockups, banners, badges) set type in the Inter stack with system fallbacks —
**outline the text or render on a machine with Inter before final PNG export**,
or the wordmark will silently fall back.

| File | Size | Use |
|---|---|---|
| `accessproof-mark.svg` | 256×256 | Primary mark, obsidian rounded canvas |
| `accessproof-mark-light.svg` | 256×256 | Mark on white |
| `accessproof-mark-mono-white.svg` / `-mono-black.svg` | 256×256 | Single-colour, transparent |
| `favicon.svg` | 256 viewBox | Site favicon (export 32×32 PNG too) |
| `accessproof-lockup-dark.svg` / `-light.svg` | 640×256 | Mark + wordmark + descriptor |
| `icon-128x128.svg` / `icon-256x256.svg` | 128 / 256 | WordPress.org plugin icon source (full-bleed square) |
| `banner-772x250.svg` / `banner-1544x500.svg` | 772×250 / 1544×500 | WordPress.org plugin banner source |
| `badge-template.svg` | 720×220 | Shareable "baseline checked" badge; placeholders `{{STORE}} {{DATE}} {{SCORE}}` replaced server-side; link wraps to dated report |
| `badge-embed.svg` | 320×96 | Compact footer/sidebar embed badge, `{{DATE}}` placeholder |

**Export step still owed before WP.org submission** (no SVG renderer was
available in this worker's environment): render `icon-128x128.png`,
`icon-256x256.png`, `banner-772x250.png`, `banner-1544x500.png` (WP.org
requires PNG/JPG for icons and banners; SVG is source only), favicon 32×32
PNG, and OG image 1200×630 (spec in `../media/LAUNCH_PLAN.md`). Visually
inspect every render at 32px and 512px per Brand Standard §3.2 before upload.
Badge rules: badge text says "baseline checked" with a date — it must never
say compliant/certified/accessible, must link to the dated report, and must
expire visually (date is part of the design, not fine print).
