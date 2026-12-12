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

## 2026-12-12 — Revenue loop 05:28 PST: SEO grader pages shipped (Worker v1.3.0)
- Telemetry (live): /health ok v1.2.0→1.3.0; Polar orders/subs: 0 AccessProof
  orders, revenue $0 (8 org orders all $0 other products); WP.org API:
  "Plugin not found" (not listed yet, installs 0).
- Bottleneck #1: Traffic — landing was the only indexable surface; the 3
  LAUNCH_PLAN §5 SEO pages all returned 404, so search/AEO intent
  (EAA checker, WooCommerce accessibility, statement generator) had
  nowhere to land. Checkout remains pulled (secrets + $0 E2E gate).
- Hypothesis: answer-first guide pages with a working grader entry form
  convert search intent into grader runs → plugin installs, at $0 and
  zero email, while WP.org review/submission is pending.
- Shipment (Impact 8/10): /eaa-checker, /woocommerce-accessibility,
  /accessibility-statement-generator — FAQPage+WebPage JSON-LD, canonical/
  OG, grader entry form (GET /?url=…#grader, never auto-scans), footer
  internal links, sitemap + llms.txt updated, HEAD supported. Claim-safe:
  no compliant/violates/certified, no checkout links (test-asserted).
- Verified: 47/47 node tests (was 46); deployed via worker/deploy.py;
  live curl 200 on all 3 pages (16.4–17.0 KB), /health {"version":"1.3.0"},
  sitemap lists 8 URLs, grader scan example.com score 28.
- Metric delta: indexable pages 5→8; revenue/installs unchanged ($0/0).
- Next: WP.org submission pack (screenshots from demo store) — needs
  Yuto's local Chrome for WP.org account; then directory listings.
  Blocked (unchanged): POLAR_ACCESS_TOKEN + TELEGRAM_BOT_TOKEN Worker
  secrets (Yuto paste, CF dashboard → accessproof → Settings → Variables).
- 2026-12-12 seeded proof: WP Playground WP7.2+Woo, 9 products/12 images audit exact match all categories; statement detection before/after correct; 5 real screenshots in plugin/assets-wporg/; Plugin Check static 31 checks: 6 errors+3 warnings found and fixed same day (escaping, placeholder order, textdomain, uninstall prefixes); runtime checks unrun (Playground SQLite limit).
- 2026-12-12 WP.org: account omnilertlab created (password in Secure Vault), plugin submitted, slug accessproof-for-woocommerce, Awaiting Review (315 queue, 1-10 days). Automated scan Pass; text-domain mismatch flagged -> fixed in code to accessproof-for-woocommerce, zip rebuilt (do not resubmit; reply to review email with fixed zip if asked).
- 2026-12-12 secrets: POLAR_ACCESS_TOKEN created (accessproof-worker, expires 2027-12-12) + saved to Worker via dashboard (user right-click paste); validate bug fixed (benefit_id required, token trim) — fake key now not_found live. License validation LIVE.
- 2026-12-12 E2E PROOF PASSED + CHECKOUT LIVE: manual Polar grant -> validate valid store -> register evidence_url -> scan-now stored score 28 -> status active -> 2nd site activation_limit_reached -> evidence page 200 disclaimer -> grant revoked -> validate not_found -> rescan-all deactivated revoked. Telegram bot @omnilert_accessproof_bot created, channel admin, TELEGRAM_BOT_TOKEN secret set. Buy buttons restored live (47/47 tests). WP.org awaiting review.
