# LAUNCH PLAN — AccessProof for WooCommerce (media & distribution)

Companion to `../brand/COPY.md` (all post/listing text lives there) and
`../brand/DESIGN.md` (tokens, badge rules). Constraints inherited from
SPEC/DECISIONS: $0 spend, **zero cold-email volume** (this plan uses none —
communities, directories, SEO, and the product's own surfaces only), claim
rules on every asset, no fabricated numbers or testimonials, every link
live-verified in the session it is published. Success gate from SPEC: ≥100
installs and ≥3 paid pilots within 30 days of WP.org approval.

---

## 1. Demo video — 30–45s (hyperframes / video-shotcraft route)

**Route:** build as a hyperframes composition (HTML/CSS frames, deterministic
render) with real product screenshots/screen captures composited in — no
stock footage, no fake UI. Export 16:9 (1920×1080, landing + YouTube), 1:1
(1080×1080, LinkedIn/X), 9:16 (1080×1920, Shorts/Reels) from the same
composition with reflowed captions. Kinetic captions burned in (most views
are muted), voiceover optional and only if it beats captions in review —
captions alone are acceptable and safer. Sound: subtle UI ticks on finding
rows, one soft confirmation tone on the evidence-pack shot; no stock music
swell. Every frame obeys DESIGN.md tokens (obsidian, Proof Blue, tabular
numbers); status rows always icon + label, never colour alone.

**Script + shot list (target 40s):**

| Time | Visual | Caption / VO |
|---|---|---|
| 0:00–0:04 | Obsidian frame. A product grid; alt-text fields under images show `IMG_2041.jpg`, blank, blank. | "Your catalog is talking to screen-reader shoppers. What's it saying?" |
| 0:04–0:09 | Grader: URL typed, scan runs, baseline score + coverage line land. | "Check any WooCommerce store free. No signup." |
| 0:09–0:17 | wp-admin fix list scrolls: alt-text counts, checkout labels, statement missing — worst first. | "The free plugin audits alt text, checkout basics, and your accessibility statement." |
| 0:17–0:24 | Statement generator: findings become a statement with manual-review items listed honestly. Merchant approves an alt-text draft. | "A statement generated from your actual findings. Drafts you approve — nothing auto-published." |
| 0:24–0:32 | Drift alert arrives ("3 new products broke your baseline"); evidence pack cover + dated scan history. | "Paid plans re-scan weekly and keep dated evidence of every check and fix." |
| 0:32–0:40 | Mark + lockup, pricing line, URL. Footer claim line visible. | "AccessProof. Free audit. Honest evidence. Not legal advice — receipts." |

**15s social hook cut:** shots 1 + 2 + 6 only ("What's your catalog saying?
Check free. AccessProof."). **Rules:** real store data or a clearly-labelled
demo store only; score shown must come from a real scan with its date/coverage
visible; no "compliant" language in captions, VO, title, or description;
end-card carries the footer claim line.

## 2. Thumbnail / OG specs

- **OG / social card:** 1200×630 PNG. Obsidian bg, mark left, "AccessProof"
  lockup, one line: "Catalog & checkout accessibility audit for WooCommerce —
  free plugin, dated evidence." Proof Blue accent bar. Text ≥40px at render
  size, readable at 400px wide. Variants per SEO page (§5) with page-specific
  headline, same template.
- **Video thumbnail:** 1280×720. Left: fix-list screenshot crop (real UI).
  Right: 3–4 words max — "What's your catalog saying?" — white on obsidian,
  one word in Proof Blue. No shocked faces, no red arrows, no fine/lawsuit
  imagery.
- **WP.org banner/icon:** sources in `../brand/logo/` (772×250, 1544×500,
  128, 256 SVG); PNG export + 32px/512px visual inspection still owed before
  submission (see DESIGN.md §7).
- **Directory gallery images:** reuse WP.org screenshots (§3) + grader result;
  1270×760 where the directory asks for it, real UI only.

## 3. WP.org screenshot list (exact screens to capture)

Capture on a clean demo store with realistic catalog data (variations
included), light wp-admin, 1280px-wide admin viewport, no other plugins'
notices visible, demo data clearly generic (no real merchant data). Caption
each in the readme:

1. **Audit overview** — AccessProof dashboard: baseline summary, counts by
   check, last-scan date. Caption: "Your catalog and checkout baseline at a
   glance."
2. **Alt-text audit** — product/variation list with missing / filename-only /
   duplicated / title-repeated flags. Caption: "Every product image checked,
   worst first."
3. **Fix list** — prioritised findings with plain-language "why it matters".
   Caption: "A fix list ordered by impact, not alphabet."
4. **Alt-text draft approval** — attribute-generated draft awaiting merchant
   approval. Caption: "Drafts from your product attributes. Nothing saves
   without your approval."
5. **Checkout basics** — label/error/heading/icon-only control findings.
   Caption: "Checkout label and error checks where failures cost orders."
6. **Statement generator** — generated statement preview with manual-review
   items. Caption: "A statement from your actual findings — honest about
   what's left."
7. **Monitoring & evidence (paid)** — drift alert + dated evidence pack
   summary, clearly labelled as the external paid service. Caption:
   "Optional paid monitoring: weekly re-scans and dated evidence packs."

## 4. Fourteen-day distribution calendar (zero cold email)

Day 0 = WP.org approval + grader live + checkout verified (launch only when
all three are true; if WP.org review runs long, grader/SEO days shift earlier
and plugin days wait — never announce an unapproved listing as live).
Cadence assumes the perpetual loop's daily capacity; each day has one primary
move plus reply/monitor duty on everything already posted.

| Day | Move | Channel / notes |
|---|---|---|
| 0 | Ship: landing + grader + plugin listing live-verified; OG cards; badge live | Own surfaces. Verify every link same-session. |
| 1 | X launch thread + LinkedIn post (COPY.md §8) | Founder voice, reply to every comment same day. |
| 2 | r/woocommerce value-first post | Disclosure first line; manual-check instructions included; link last. |
| 3 | Product Hunt launch (if a suitable weekday; else swap with Day 5) | Gallery = real screenshots; first comment = honesty positioning. |
| 4 | SEO page 1 live: EAA checker (§5) with embedded grader | Internal links from landing + grader result page. |
| 5 | Indie Hackers launch post | Distribution-thesis angle; honest status, no revenue claims. |
| 6 | r/wordpress statement-honesty post | Different angle from Day 2; free fill-in structure. |
| 7 | Week-1 review: installs, grader completions, top objections → fix list | Feed objections into FAQ/copy; publish a short "what we learned" X post. |
| 8 | SEO page 2 live: accessibility statement generator/checker | Targets statement intent; embeds generator CTA to plugin. |
| 9 | AlternativeTo + SaaSHub-style directory submissions | Copy in COPY.md §9; category listings, no competitor disparagement. |
| 10 | Affiliate one-pager to warm contacts only (existing relationships, communities we're already in) | COPY.md §10. No cold outreach, no scraped lists. |
| 11 | SEO page 3 live: WooCommerce accessibility guide | Catalog/checkout deep-dive; links to grader + plugin. |
| 12 | 15s hook cut to Shorts/Reels/X; repost best-performing Day 1–6 asset with new framing | Only repost what measurably worked; no spam cadence. |
| 13 | Agency angle post (LinkedIn/X): white-label evidence + bulk prospect scans | Speaks to the $79 tier; grader as prospecting demo. |
| 14 | Two-week review vs gate trajectory (installs, pilots, grader→install rate) | Decide: double down, pricing test ($19 entry fallback per DECISIONS), or pivot prep. Log in GROWTH_LEDGER (parent-owned). |

Ongoing after Day 14: weekly SEO/comparison page or guide update, community
presence where merchants ask accessibility questions (answer helpfully, link
only when relevant), directory completeness sweep, badge/report sharing loop
is the always-on channel. **Never:** cold email, DM blasts, fake reviews,
install incentives, or posting the same launch text across subreddits.

## 5. SEO / AEO pages

Each page: genuinely useful standalone content, embedded grader or generator
CTA, JSON-LD (SoftwareApplication / FAQ where accurate), claim-safe language,
footer line, internal links to the other two pages + plugin. No thin
programmatic spam; three strong pages beat thirty doorway pages.

1. **`/eaa-checker`** — intent: merchant/agency checking whether a store has
   EAA-relevant gaps ("EAA checker", "European Accessibility Act checker",
   "EAA website check"). Content: what the EAA covers for e-commerce since
   28 Jun 2025 **[verify before publishing]**, what a technical check can and
   cannot establish, embedded grader, enforcement facts sourced and dated,
   FAQ schema. This is the top-of-funnel page; grader completion is its KPI.
2. **`/accessibility-statement-generator`** (+ checker angle in-page) —
   intent: "accessibility statement generator", "accessibility statement
   example WooCommerce", "do I need an accessibility statement". Content:
   honest-statement structure, fill-in example, why boilerplate backfires,
   checker (paste URL → statement detected/not detected), plugin CTA for
   findings-generated statements.
3. **`/woocommerce-accessibility`** — intent: "WooCommerce accessibility",
   "WooCommerce alt text", "accessible checkout WooCommerce". Content: the
   catalog-specific failure patterns (four alt-text classes), checkout
   label/error basics, heading/icon controls, manual-check instructions,
   plugin CTA. This page ranks for our wedge and converts best.

AEO notes: answer-first paragraphs under question headings, dated facts with
sources, `llms.txt` pointing at these three pages + pricing + FAQ, consistent
entity naming (AccessProof for WooCommerce by OmniLertLab) so AI answers cite
us accurately — including the "not legal advice" limit, which is part of the
positioning.

## 6. Success metrics per channel

North-star gate (SPEC): **≥100 installs + ≥3 paid pilots in 30 days post
WP.org approval.** Channel metrics feed that; vanity metrics don't count.

| Channel | Primary metric | Secondary / guardrail |
|---|---|---|
| WP.org listing | Installs/day, active installs | Listing CTR (views→install), support threads answered <24h, zero claim-rule complaints |
| Web grader | Completed checks/day | Grader→plugin click rate, report shares, badge embeds live |
| Landing | Grader starts, pricing-page views | Bounce on hero, FAQ expansion (objection mining) |
| SEO pages | Organic clicks per page | Grader completions from `/eaa-checker`, plugin clicks from `/woocommerce-accessibility` |
| X / LinkedIn | Profile→grader clicks, replies from merchants/agencies | Follower count is not a KPI; save/bookmark rate on educational posts |
| Reddit | Upvote ratio + substantive comments, referral grader checks | Mod removals = 0; any removal triggers format review before reposting |
| Product Hunt / directories | Referral installs + grader checks in launch week | Listing completeness; no incentivised votes, ever |
| Affiliate | Referred paid plans, recurring revenue share | Zero claim-rule violations by affiliates; revoke if scare copy appears |
| Paid tiers | Pilots started, Store→Agency mix, churn | Evidence packs exported (value proof), drift alerts acted on |
| Video | Completion rate, click-through to grader | Caption-on view share; re-cut hook if 0–4s drop-off is steep |

Review rhythm: Day 7 and Day 14 checkpoints (§4), then the perpetual loop's
bottleneck diagnosis (traffic → grader completion → install → activation →
paid) owns prioritisation. If installs come without paid conversion, the
DECISIONS.md mitigations apply in order: sharpen paid value (evidence/agency),
test $19 entry, then pivot gate — in that order, with data, not vibes.
