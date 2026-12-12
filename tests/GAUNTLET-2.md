# GAUNTLET-2 — AccessProof re-review (post-fix, Worker v1.1.0)

Date: 2026-12-12. Scope: live `https://accessproof.omnilert.tech` via
sandbox curl only (never logged-in Chrome), `worker/src/index.js` +
`worker/test.mjs` (run: **33/33 pass**), `plugin/accessproof-woo/`
(PHP/readme/zip; zip verified byte-identical to source), readme/landing
claim audit. No code fixed, nothing deployed, MEMORY.md untouched.
`POLAR_ACCESS_TOKEN` + `TELEGRAM_BOT_TOKEN` intentionally unset and
checkout CTAs intentionally pulled were judged as instructed: paid plans
must not be sellable until those land; everything else should hold.

## Verdicts

**(a) WordPress.org submission: NO-SHIP (near — small, closable gates).**
The free plugin is now honestly described, capability-hardened and
cache-bounded in code, external-service disclosure matches live legal
pages, and the paid pilot is no longer sold as instant/automated. But the
readme still lists 5 screenshots that do not exist anywhere in the
workspace, `Contributors: omnilertlab` is still unverified as the WP.org
username (QA-NOTES.md says both are owed), there is no Plugin Check /
`php -l` / seeded-catalog install evidence in the workspace (QA-NOTES
says owed; GROWTH_LEDGER claims a WP Playground activation — the two
records disagree and neither is a test report), and the readme still
promises paid evidence contents the product does not produce (H3 below).
Submitting in this state invites a reviewer round-trip on exactly the
disclosure surface WP.org reads first.

**(b) Re-enabling checkout once the two secrets are set: NO-SHIP.**
Secrets alone do not make the paid service deliverable. The plugin
throws away the only evidence-pack link, drift alerts go to the operator
not the customer, no scheduled weekly caller is evidenced, cancellation
never stops monitoring, the analyser still has a quadratic CPU hole
(9.7 s on a 200 KB comment-flood page), and no $0 end-to-end purchase →
validate → register → evidence → scan-now → drift proof exists. A first
paying customer would still not receive what the pricing page describes.

---

## Original 7 gates — re-test results

| # | Gate | Result |
|---|------|--------|
| 1 | Paid fulfillment exists or upsell removed; secrets; $0 E2E | **Partial.** Fulfillment MVP exists (register/scan-now/evidence/rescan-all, D1 schema, caps). Checkout correctly pulled: landing has 0 `buy.polar`/`polar_cl_` links, 2 founding-pilot mailtos, JSON-LD offers are `PreOrder`. But delivery to the customer is broken (H1/H2) and no E2E purchase proof exists. |
| 2 | License bound to site + tier; unknown ≠ valid; plugin distinguishes not-configured | **Mostly holds.** Live fake key → `200 {"valid":false,"reason":"not_configured","tier":null}`; register/scan-now → `403 not_configured`. Code: empty/unknown status, unknown benefit, missing site_url, no D1 all fail closed; Store 1 / Agency 5 caps in D1 (unit-tested). Plugin maps `not_configured`/503/unreachable distinctly from invalid. Residuals: M3. |
| 3 | Signed scan-bound badge; empty/duplicate alt no full credit; statement > href substring | **Mostly holds.** Live: unsigned badge → 400/403, tampered score/host/cov/date on a real signed badge → 403 each, signed → 200, favicon is the shield (no 100 badge), impossible date → 400. Local probes below. Residual gaming: M1. |
| 4 | CPU-bounded analyser + body deadline; rate limit survives rotation | **Fails.** Original regex cases now ≤50 ms, one 8 s deadline covers redirects + drip in code — but `stripNoise` is quadratic (H4). Rate limiting still does not survive rotation (M2): 25 scan POSTs in a row, zero 429s against a 10/hr/IP limit (sandbox egress/colo rotation, same as gauntlet 1). |
| 5 | SSRF transition embeddings + DNS story; Origin/content-type; no `?url=` auto-scan | **Holds with documented residual.** Live: NAT64, local-use NAT64, 6to4, Teredo, SIIT, mapped/encoded/decimal/octal IPs, nip.io/sslip.io, dotted/dashed embedded-private hostnames, ports, credentials, `file://`, `.local`/`.internal` → all 400. No-Origin → 403, cross-Origin → 403, `text/plain` → 415. `?url=` only prefills. DNS-rebinding residual is documented in code/README (no pinning in Workers; egress is the backstop) — accepted as a stated limit, not a silent one. Self-scan → 502 `upstream_status_522`. |
| 6 | Plugin object-level caps, audit cache + variation cap, statement >200 pages, decorative path, shared warning | **Holds in code** (not install-tested). Alt writes require `edit_post` per attachment, statement draft requires `edit_pages`, license add/replace/clear/validate require `manage_options`, nonces on all handlers. Audit + statement transient-cached 6 h with invalidation hooks; variation cap counts imageless variations; contexts capped at 10 with exact counts; statement check is targeted LIKE + common slugs + menus/widgets/FSE parts, English-only limit disclosed on-screen and in readme; decorative marking + shared-image warning present. Residuals: M4. |
| 7 | WP.org pack: Plugin Check + install test, current Tested-up-to, SVN assets, live legal pages, sourced claims | **Partial.** `Tested up to: 7.2`, `Requires at least: 6.5` (consistent with `Requires Plugins`), `license.txt` in zip, `/terms` `/privacy` `/refunds` live on GET with entity/contact/claim-limits/14-day refund, enforcement-fines copy and affiliate claims gone from landing, sample evidence pack live and labelled, plugin GitHub link resolves (200, public repo). Missing: screenshots, contributor verification, Plugin Check/install evidence (verdict a). |

Score probes (local `analyzeHtml`, otherwise-perfect page): 50× empty
unmarked alt → **70** (alt 0/30, was 100); 50× duplicate alt +
title-only/dangling `aria-labelledby` + `/blog/accessibility` → **26**
(was 100); no images + no fields → **80, coverage 45%, cap disclosed**
(was renormalised 100); placeholder-only and label-for-nonexistent →
labels 0/25. Live `example.com` scan → 28/100, coverage 45%, cap 80,
signed badge issued and verified.

Webhook: live unsigned/forged/plain-HMAC-shaped/stale → 401
`invalid_signature` every time. Local: valid Standard-Webhooks signature
verifies; plain HMAC (with or without `v1,`) rejected; ±301 s rejected;
malformed/short `whsec_` fails closed (no throw); replay of a signed
event in-isolate → `{"ok":true,"duplicate":true}` (D1 `webhook_events`
is the cross-colo path in code). Health: `{"ok":true,"version":"1.1.0"}`
— no config leak.

---

## Remaining findings, ranked

### H1. Customer never receives the evidence pack (checkout blocker)
`register_site()` in the plugin POSTs to `/api/site/register`, checks
only the HTTP status, and **discards the response body** — including
`evidence_url`, the one-time token link that is the entire paid
deliverable. It is never stored or shown in wp-admin. Worse, every
"Validate now" re-registers and **rotates the token**, invalidating any
previously shared evidence link. There is also no scan-now button in the
plugin and no onboarding email anywhere in the Worker, so a paying
merchant's journey is: pay → paste key → "registered for founding pilot,
we will contact you" → nothing reachable. Evidence: plugin
`register_site()` (~line 1330), settings screen (no evidence link),
Worker `handleSiteRegister` (token shown once, rotation on re-register).

### H2. Drift alerts and weekly re-scans don't reach/run for customers (checkout blocker)
Drift detection exists, but `storeScan()` sends the alert via
`telegramAlert()` to the operator chat (`-1005765585746`) only — no
customer email/notification path exists in the Worker. The pricing page
sells "Drift alerts when the score drops" to the merchant. Weekly
re-scans depend on a VM loop calling `/api/internal/rescan-all` (secret
is set live: unauthenticated → 401, not 503), but no scheduled caller is
evidenced in the workspace — GROWTH_LEDGER mentions a 4 h revenue loop
for Polar order polling, not a weekly rescan job. Until a scheduler is
proven to fire, "weekly" is an endpoint, not a service. Rescan is also
sequential over up to 50 sites × 8 s fetch deadline, so one slow/dead
store delays the batch and a comment-flood store (H4) can stall it.

### H3. Paid claims still exceed the delivered evidence pack
Readme (×2) and landing JSON-LD promise evidence packs containing
"findings, **fixes, statement version**, scan history and manual-review
items" and Agency "**white-label** evidence reports". The actual
evidence page contains findings, coverage, scan history, limitations and
manual-review items — no fixes, no statement version, AccessProof
branding throughout (no white-label). Landing body copy is clean; the
overclaim survives in readme + structured data, i.e. the surfaces
reviewers and AI engines quote. Trim to delivered scope or build it.

### H4. Analyser CPU DoS not fully closed: `stripNoise` is quadratic
Original cases fixed (600 KB unclosed anchors 10.1 s → 50 ms; labels,
nested anchors, entity/attr floods all ≤50 ms locally). But
`stripNoise()` re-searches all six block openers from the current offset
on every block, so pages with many small blocks are O(n²):
`<!-- x -->`×20,000 (200 KB) → **9,567 ms**; `<!---->`×25,000 →
**12,404 ms**; `<svg></svg>`×10,000 → 3,617 ms; `<script></script>`×10,000
→ 4,615 ms; a normal page + 5,000 comments → 609 ms (scaling is cleanly
quadratic: 5k/10k/20k comments = 615/2,396/9,567 ms). Reachable by
anyone who can host a page and submit it to the grader (Origin check is
CSRF protection, not authentication — curl sets the header), and by any
registered store page via scan-now/rescan-all. The 33-test suite has no
many-small-blocks case, and GROWTH_LEDGER's "CPU cap (10s→≤60ms)" claim
is false for this input class. Needs a single-pass stripper (or a hard
work budget) plus adversarial regression tests for comment/script/svg
floods before checkout, and ideally before WP.org reviewers probe the
external service.

### H5. Cancellation/revocation never stops monitoring; terms say it does
The webhook handler only alerts on `order.created` /
`subscription.created`; cancellation, revocation and expiry events are
ignored, `sites.active` is never set to 0, and `rescan-all` never
re-validates the license (it can't — keys are hashed). A churned or
refunded customer keeps weekly scans and evidence updates indefinitely,
contradicting Terms ("cancellation stops future renewals and
monitoring"). Tier downgrade Agency→Store likewise leaves >1 sites
active. Needs a webhook-driven deactivation path (or periodic Polar
re-validation keyed by something other than the hashed key) before
taking money.

### M1. Score still gameable to 100 without a real baseline (disclosed, but sellable)
Local probes, otherwise-perfect page: 50 product images all
`alt="" role="presentation"` (or `aria-hidden="true"`) → **100**;
near-duplicate alt with suffix numbers ("Red widget 0…49") → **100**;
a link labelled "Accessibility statement" pointing at `/sale` → statement
pass, **100** (phrase alone suffices; destination content never checked,
only "not assessed" disclosed); `/2026/accessibility-statement` news path
→ pass. The limitations text is honest and the badge now binds
score+host+date+coverage, so this is self-deception with a signed
receipt rather than forgery — but the badge is the viral surface and
"100/100" will be screenshot without the limitations. At minimum,
decorative-marked share and statement-destination sanity deserve a cap
or a warn.

### M2. Rate limiting remains decorative against rotation
25 sequential scan POSTs (limit 10/hr/IP, counted before SSRF
validation) produced 25× 400 and zero 429s; the earlier 30-target SSRF
batch likewise. Sandbox egress IP/colo rotates per request, which is
precisely the attacker model (IPv6 /64, colo spread). Per-target-host
cap (15/hr, cache hits exempt) and failure caching help the target side;
the license endpoint remains a validity oracle (`not_found`/`expired`/
`not_active`/`unknown_benefit` are distinguishable once configured) at
effectively unthrottled distributed rates. Documented honestly in
README; still a known-open abuse surface for a paid launch.

### M3. License/onboarding UX residuals
Plugin maps `activation_limit_reached`, `unknown_benefit`,
`unknown_status`, `storage_not_configured`, `benefit_mapping_not_configured`
all to "unexpected response / unreachable — try Validate now later",
which loops forever for a Store customer who registered the wrong host
(www vs apex count as different sites under `siteKey` = host+path) or
exceeds the cap. `activateSite` cap check is count-then-insert,
non-atomic — parallel validations for different sites can exceed
Store 1 / Agency 5. No guidance anywhere on where the license key
arrives after Polar checkout or that the plugin must be installed first.

### M4. Plugin residuals (code-reviewed only; no install test)
Statement detection still false-positives on any page title/menu URL
containing "accessibility" (evidence list is shown, so the merchant can
judge — acceptable, but "detected" is generous). Audit rows are still
fully materialised before 50/page pagination; transient caching bounds
frequency, not peak memory at the 5,000/5,000 cap. Statement LIKE query
over `post_content` can be slow on huge posts tables (6 h cache
mitigates). Decorative marking has no unmark UI. License key remains in
plaintext options (now admin-only to change; standard for WP plugins,
worth a stated decision). English-only statement detection is disclosed
everywhere — good — but remains a real gap for the EU pitch.

### M5. Landing/legal polish
HEAD requests 404 on `/`, `/terms`, `/privacy`, `/refunds`, `/health`,
`/llms.txt`, `/badge.svg` (GET-only routing) — link checkers, some
crawlers and uptime monitors will report the legal pages as missing.
`og:image` points at `/favicon.ico` (an SVG shield, not a share card).
JSON-LD offers still carry prices for a pilot that cannot be bought
(`PreOrder` mitigates). Privacy page says grader cache "up to 15
minutes" and IP "hashed for rate limiting" — accurate. Terms promise
evidence page "remains readable" after cancellation — true today only
because nothing ever deactivates (H5); keep the promise and fix H5 to
match, not vice versa.

### Low
- Badge accepts any real date ≥2020 up to tomorrow; a signed badge never
  expires (stale 100s circulate forever — date is printed, mitigated).
- Scan cache keyed by initial URL for 15 min: fix your statement,
  re-scan, still told fail (cached) — `cached:true` is surfaced in UI.
- Label detail arithmetic double-counts dangling-aria + title-only
  fields in the breakdown text (totals still correct).
- `wrangler.toml` in repo still shows D1/vars/routes commented out —
  deploy truth lives in `deploy.py`/STATE.json; a fresh clone cannot
  reproduce production from the toml alone.
- QA-NOTES.md and GROWTH_LEDGER.md disagree on install-test status;
  reconcile before submission so the next reviewer (human or agent)
  isn't misled.

## What held (verified live or by probe — keep it)

Signed badge (forge/tamper → 403, signed → 200); score integrity on the
original gauntlet probes (100→70, 100→26, renormalised 100→80 capped);
SSRF literal/encoded/transition/wildcard blocks; Origin + content-type
gates; `?url=` prefill-only; webhook Standard-Webhooks-only with replay
dedup and fail-closed malformed secrets; license fail-closed
`not_configured` with plugin-side honest messaging; checkout CTAs fully
pulled (0 Polar links live); legal pages + sample evidence live;
enforcement/affiliate overclaims removed from landing; health leaks
nothing; plugin capability model, transient caching, variation cap,
decorative/shared-image handling in code; zip matches source; 33/33
worker tests pass.

## Minimum gates

**Before WP.org submission:** (1) screenshot-1..5.png + icon/banner in
SVN `assets/`, or delete the Screenshots section; (2) confirm
`Contributors: omnilertlab` is the real WP.org username; (3) Plugin
Check + `php -l` + seeded WP+Woo install test with a written result
(capability matrix, audit counts, statement check, license
not-configured path), and reconcile QA-NOTES/GROWTH_LEDGER; (4) trim
readme paid claims to delivered scope (drop fixes/statement-version/
white-label or build them).

**Before re-enabling checkout (in addition to setting
`POLAR_ACCESS_TOKEN` + `TELEGRAM_BOT_TOKEN`):** (1) plugin stores and
shows the evidence URL (and re-validation must not silently rotate a
shared link); customer-facing drift notification path; (2) proven
scheduled weekly rescan caller; (3) cancellation/revocation stops
monitoring per Terms; (4) `stripNoise` linear-time fix + comment/script/
svg-flood regression tests; (5) $0 E2E proof: purchase → key delivery →
plugin validate → register → evidence page populated → scan-now →
drift alert received by the customer → cancel → monitoring stops;
(6) activation-limit and www/apex UX copy fixed.
