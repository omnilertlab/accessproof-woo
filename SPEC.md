# SPEC — AccessProof for WooCommerce v1

## Offer ladder
- **Free plugin (WordPress.org):** catalog alt-text audit (missing /
  filename-only / duplicated / title-repeated), checkout label & error
  basics, heading order, icon-only controls, accessibility-statement
  presence check + statement generator from findings, prioritized fix list
  in wp-admin, merchant-approved alt-text drafts from product attributes.
- **Free web grader:** zero-login URL check (statement presence, alt-text
  sampling, heading/label basics), score + top failures + shareable dated
  report link + badge. Never says "compliant".
- **Store $29/mo ($290/yr):** weekly re-scan, drift alerts (new products/
  images breaking baseline), dated evidence pack (findings, fixes,
  statement version, scan history, manual-review items), 1 store.
- **Agency $79/mo ($790/yr):** 5 stores, white-label evidence reports,
  portfolio view, bulk prospect scans. Extra stores later.
- Affiliate 30% recurring via Polar.

## Architecture ($0)
- Plugin: PHP, WP/Woo APIs only, local checks, no external calls in free
  tier except optional grader link. Paid tier talks to Worker API with
  Polar license key.
- Worker (Hono-style, single file v1): landing + grader + /api/scan
  (SSRF-guarded fetch, deterministic HTML checks), /api/health, Polar
  webhook (HMAC verify, idempotent), license validation via Polar API,
  Telegram [ACCESSPROOF] 💸 SALE alert. Cache API for public reads,
  0 KV writes, 0 new Cron Triggers (VM loop does re-scans).
- D1: sites, scans, entitlements (added when paid pilots start; v1 grader
  is stateless + cache).
- Domain: accessproof.omnilert.tech (workers.dev fallback until DNS set).

## Claim rules (inherit Camber, strict)
Footer everywhere: "Continuous technical baseline monitoring. Not legal
advice or a legal audit." Never claim a site "violates" the EAA or is
"compliant". Findings phrased as detected / not detected in scanned pages,
with coverage + limitations on every report.

## Success gates
- v1 live: plugin zip passes WP.org guidelines self-check, grader live,
  Polar products + checkout links live, webhook E2E $0-verified.
- 30 days post WP.org approval: ≥100 installs, ≥3 paid pilots.
- Kill/pivot: installs without paid conversion → Framer Launch Proof pivot;
  no installs → Apify lead-enricher becomes flagship distribution test.

## Phase plan
0 Discovery/spec lock ✅ 2026-12-12 · 1 Brand + grader prototype ·
2 Plugin + Worker + Polar wiring · 3 Adversarial QA gauntlet + deploy ·
4 Launch media, SEO/AEO, WP.org submission, directories, communities ·
5 Perpetual 4h revenue loop (diagnose → fix → distribute → learn).
