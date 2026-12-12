# GROWTH_LEDGER — AccessProof

## 2026-12-12 — Phase 0 lock
- Hypothesis: WordPress.org in-admin discovery + WooCommerce-specific EAA
  evidence wedge converts where developer utilities didn't ($0 portfolio).
- Evidence: DECISIONS.md (Tracks A/B/C, competitor pricing/installs).
- Bottleneck #1: distribution (pre-launch). Fix: free plugin + free grader
  + badge; Apify lead-enricher queued as agency prospecting surface.
- Metrics: revenue $0, installs 0, grader scans 0. Baseline.

## 2026-12-12 — Phases 1–2 built & live (same day)
- Brand locked: Proof Blue #2F7DFF, tick primitive; PNG icons/banners exported + visually verified; registry updated in BRAND_STANDARD.md.
- Worker LIVE https://accessproof.omnilert.tech (custom domain + workers.dev): landing + zero-login grader + SSRF-guarded /api/scan (verified: example.com score 31 with honest findings; metadata IP blocked), 17/17 tests pass, Polar checkout links wired ($29/$290/$79/$790).
- Polar: 4 products + 2 license benefits + 4 checkout links + webhook endpoint created; webhook secret injected into CF Worker secret without exposure; unsigned webhook → 401 verified.
- Plugin v1.0.0 built + zipped (23.9 KB): catalog alt audit, statement check/generator, checkout basics, merchant-approved alt drafts, license settings. Not yet run in real WP+Woo.
- Perpetual loop armed: cron accessproof-revenue-loop-4h (every 4h, Polar order poll = sale alerts until Telegram token set).
- Blocked (Yuto paste, CF dashboard → accessproof Worker → Settings → Variables): POLAR_ACCESS_TOKEN (license validation), TELEGRAM_BOT_TOKEN (instant sale alerts). Everything else unblocked.
- Bottleneck #1: distribution — WP.org submission next (account + screenshots), then directories/communities/SEO.

## 2026-12-12 — Gauntlet NO-SHIP → fixes → v1.1.0 live
- Red-team found paid fulfillment vaporware, forgeable badge/score, CPU DoS. Checkout CTAs pulled same hour (founding pilot mailto, 0 checkout links live).
- Worker v1.1.0 deployed: signed badges (forged 403 live), score integrity (woocommerce.com 100→84 @75% coverage), CPU cap (original cases ≤60ms; comment-flood class found in re-review, fixed linear in v1.2.0: 20k comments 12ms), SSRF embeddings blocked, Standard-Webhooks-only (unsigned 401), license binding D1 caps Store 1/Agency 5, fulfillment MVP (register/evidence/scan-now/rescan-all), /terms /privacy /refunds live, 33/33 tests.
- Plugin hardened: capabilities, transient cache, honest pilot copy, Tested up to 7.2. Real install proven via WP Playground: WP 7.2 + WooCommerce, activation ok.
- Still blocked: POLAR_ACCESS_TOKEN + TELEGRAM_BOT_TOKEN Worker secrets (Yuto paste) — checkout stays pulled until re-review + secrets.
- 2026-12-12 round 2: Worker v1.2.0 live (46/46 tests) — linear stripNoise, D1 rate counters, license re-validation + deactivation on cancel/revoke/refund, drift status endpoint (header auth), claims trimmed, og.svg, HEAD. Plugin: evidence link stored/shown admin-only, no rotate-on-validate, scan-now UI, drift notice, per-reason license copy. Weekly rescan cron armed Mon ~06:42 UTC. Checkout still pulled pending secrets + $0 E2E.
