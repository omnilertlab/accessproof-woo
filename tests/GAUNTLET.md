# GAUNTLET — AccessProof for WooCommerce (Cluster F adversarial QA)

Date: 2026-12-12. Scope: live `https://accessproof.omnilert.tech` (landing,
`POST /api/scan`, `/health`, `/badge.svg`, `/llms.txt`,
`POST /api/license/validate`, `POST /webhooks/polar`) via sandbox curl only
(never logged-in Chrome), `worker/src/index.js` + `worker/test.mjs`,
`plugin/accessproof-woo/` (PHP/readme/zip), `brand/COPY.md`, SPEC/DECISIONS.
No code was fixed, nothing deployed. PHP syntax checked with `php-parser`
(npm, in /tmp) — all 3 PHP files parse; that is **not** `php -l` and not a
WordPress install test. Worker unit tests: 17/17 pass.

## Verdict: NO-SHIP

**Do not submit to WordPress.org and do not sell the paid plans in the
current state.** The free plugin's local audit is the strongest part. The
paid service being sold at $29–$790 does not exist behind the checkout,
license validation is dead live, the grader score and badge can be forged
to 100/100 by anyone, and the public scan endpoint has a CPU-DoS hole.
Submitting now risks a WP.org rejection for a non-functioning/misdescribed
external service and, worse, a first paying customer who gets nothing.

Minimum gates before re-review are listed at the end.

---

## Critical

### C1. Paid service is vaporware; license + sale alert are dead live
- Live `GET /health`: `{"polar_configured":false,"webhook_configured":true,"telegram_configured":false}`.
- Live `POST /api/license/validate` with a fake key + site_url:
  `200 {"valid":false,"reason":"not_configured"}`. The plugin
  (`validate_license()`, accessproof-woo.php:1025-1040) maps any 200 with
  `valid:false` to **"That license key was not recognised for this
  store"** — a real paying customer would be told their key is wrong.
- The Worker has no routes, storage, scheduler or code for weekly
  re-scans, drift alerts, evidence packs, white-label reports, portfolio
  view or bulk prospect scans (route table index.js:1042-1120 is landing,
  health, scan, license, webhook, badge, llms/robots/sitemap only; no D1).
  Yet landing pricing, readme "Optional paid service", plugin Settings and
  the license-valid notice ("Weekly re-scans, drift alerts and dated
  evidence packs are active for this store") all sell/announce them.
- All four Polar checkouts are live and correctly priced (verified by
  curl: Store $29/$290, Agency $79/$790, titles match STATE.json), and
  Telegram is unconfigured, so a sale would not even alert. Money can be
  taken; nothing can be delivered; nobody would be paged.
- There is also no post-purchase onboarding anywhere: where the license
  key arrives, where the store URL is registered, how evidence is
  delivered. A merchant paying $29 has no next step.

### C2. Grader score and badge are forgeable to 100/100
- `GET /badge.svg?score=100&date=2026-12-12` returns a green
  "AccessProof baseline: 100/100" badge to anyone, unauthenticated, bound
  to no scan, store or report. `/favicon.ico` even serves a 100 badge.
  The badge is the viral/trust surface and it proves nothing.
- Local `analyzeHtml` probe: a page with 50 product images all `alt=""`,
  one `/accessibility-statement` link, H1, lang and meta scores
  **100/100** (empty alt = full 25/25 "pass"). A second probe with 50
  images sharing identical alt "Red widget", a form field labelled only by
  `title` + `aria-labelledby="nonexistent"`, and a blog link
  `/blog/accessibility` also scores **100/100** — duplicated alt is not
  checked by the grader at all, dangling aria references and `title`
  count as labels, any href containing "accessibility" earns the full
  20-point statement pass with content explicitly "not assessed".
- Renormalisation inflates further: live scan of `https://woocommerce.com/`
  returned **100/100 with 0 form fields sampled** (labels check dropped
  from the denominator). Title/meta/viewport — SEO basics, not
  accessibility — are worth 12 points. The limitations text is honest,
  but the big number and badge are what will be screenshot and sold.

### C3. Unauthenticated CPU DoS in the HTML analyser; slow-drip fetch
Local timings against `analyzeHtml` (1.5 MB cap is the only guard):
- 600 KB of unclosed `<a href=x>` → **10,099 ms**
- 520 KB of unclosed `<label>` + inputs → **3,009 ms**
- 390 KB nested anchors → **2,745 ms**
The anchor/label/heading regexes backtrack catastrophically on
adversarial markup. Anyone can host such a page and POST it to
`/api/scan` repeatedly (failures aren't cached), or distribute
`/?url=<evil>` links that auto-run the scan in every visitor's browser
(landing JS runs `?url=` on load). Separately, `fetchHtmlGuarded` clears
the 8 s timeout once response *headers* arrive (index.js:438-450), so a
target that drips the body byte-by-byte holds the invocation with no
deadline; the byte cap does not bound time. SPEC's "CPU p99 < 10 ms" is
not remotely true for hostile input.

---

## High

### H1. SSRF: literal/redirect defences hold, DNS + transition addresses don't
Held live: `169.254.169.254`, `2130706433`, `0x7f000001`,
`[::ffff:7f00:1]` → `400 host_not_allowed`; non-default port, embedded
credentials, `file://` → 400; redirect to metadata via postman-echo →
`502 redirect_host_not_allowed`; self-scan → `522` (Cloudflare loop
protection); slow target → `fetch_timeout` at ~8.7 s.
Not held:
- `http://127.0.0.1.nip.io/` and `http://169.254.169.254.nip.io/...` pass
  the validator and are fetched; only Cloudflare egress refused them
  (`502 upstream_status_530`). The code comment admits DNS cannot be
  pinned — the product's SSRF safety is currently "Cloudflare probably
  blocks it", untested for every resolver/rebinding variant.
- Validator **allows** NAT64 `http://[64:ff9b::a9fe:a9fe]/`, local-use
  NAT64 `[64:ff9b:1::a9fe:a9fe]`, 6to4 `[2002:7f00:1::]`, Teredo
  `[2001:0:...]`, and SIIT `[::ffff:0:127.0.0.1]` (local probe) — all
  embed private IPv4 targets the IPv4 checks would block.
- No `Content-Type` or `Origin` check on `/api/scan`: a cross-site
  `text/plain` POST executed a scan live (`200`, example.com scored 31).
  Combined with `?url=` auto-run, third parties can spend visitors'
  rate-limit budget and aim the scanner at targets of their choosing.
  Arbitrary public-URL GET (internal services on public hostnames, cloud
  APIs) is inherent to the grader and is not mitigated beyond the above.

### H2. License validation binds to nothing
- Worker ignores `site_url` entirely (only `key`/`license_key` are read),
  despite readme/plugin claims that it checks "the subscription covers
  this store" / "store URL on your subscription". One key works on
  unlimited stores; the Agency 5-store limit is unenforceable.
- Stubbed-Polar probe: a response with empty `status`, `valid:true` and
  an unknown `benefit_id` returns `{"valid":true,"tier":"unknown"}` —
  empty status counts as valid (index.js:1014), unknown tier still
  grants. If `POLAR_ORGANIZATION_ID` is unset (health cannot confirm),
  a license key from another Polar benefit/seller is a plausible bypass.
- Plugin stores the key in plaintext options and lets any
  `manage_woocommerce` user clear/replace it (see H5).

### H3. Rate limiting is decorative against rotation
Limit is per full IP, in per-datacentre Cache API, read-modify-write
with no atomicity (comment admits "per-datacentre and racy"). Live: 30
parallel + 25 sequential scan requests produced **zero 429s** — with the
caveat that sandbox egress IP and Cloudflare colo rotated per request
(`/cdn-cgi/trace` showed 8 different IPs/colos in 8 calls), which is
exactly the point: IPv6 /64 rotation, colo spread or modest parallelism
dilutes the 20/hr scan and 60/hr license limits to noise. Scan cache
also only appeared on the 3rd identical request (`cached:false,false,true`),
so cache-based abuse damping is best-effort at best. License endpoint
remains a key-validity oracle (distinct `not_found`/`expired`/
`not_active` reasons) at effectively unthrottled rates.

### H4. Webhook: unsigned/forged correctly 401, but replayable by design
Live unsigned and forged-signature posts → `401 invalid_signature`;
stale timestamp → 401. But `verifyPolarSignature` also accepts a plain
HMAC of the body with **no timestamp** (local probe: plain sig + fresh
standard headers → `true`), so a captured signature+body replays
forever; the Standard-Webhooks 5-minute window is optional for an
attacker who has the plain form. Idempotency is an in-memory per-isolate
Set (code TODO admits cross-isolate replays duplicate). A malformed
`whsec_` secret throws `InvalidCharacterError` → 500 instead of a clean
401/503. Impact today is limited (webhook only sends a Telegram alert,
which is unconfigured — C1), but this becomes the entitlement path the
moment paid fulfillment exists.

### H5. Plugin capability model over-grants shop managers
Every screen/write requires only `manage_woocommerce` when WooCommerce
is active. That role can therefore, via this plugin alone:
- write alt text to **any** attachment ID (`handle_approve_alts` checks
  post type only — site logo, private media, other plugins' assets);
- create draft **pages** (`handle_create_statement` → `wp_insert_post`)
  without `edit_pages`/`publish_pages`;
- overwrite/clear the license key and change settings without
  `manage_options`.
Nonces and capability checks are present on all four handlers (good),
but the capability chosen is too broad for options/page/media writes.
Expect WP.org Plugin Check / reviewer questions; a shop-manager account
compromise becomes a content-integrity issue.

### H6. Plugin audit will time out / misreport on real catalogs
- Full audit runs on **every** admin page load (dashboard, drafts,
  statement preview); no transient cache (deactivate/uninstall delete a
  transient that is never set). `product_context()` does
  `wc_get_product` + term + attribute lookups per product and again per
  variation parent — classic N+1 at the advertised 5,000+5,000 cap.
- Variation cap bug: `scanned_variations` increments only when a
  variation *has* a thumbnail, so a catalog with 100k imageless
  variations never trips the cap and scans unbounded.
- Statement check reads only the first 200 published pages (by ID) and
  only English "accessibility" — EU stores with Barrierefreiheit /
  accessibilité statements, FSE template-part footers, or >200 pages get
  false "not detected". Conversely any page/menu mentioning
  "accessibility" (font-size widget, blog post) is false "detected".
- Contexts per image are unbounded; rows are fully materialised before
  50-per-page pagination. Memory/time failure mode is a white screen on
  exactly the large catalogs that need the tool.

### H7. WP.org submission blockers beyond C1
- Readme lists 5 screenshots; the zip contains none and there is no
  SVN `assets/` evidence in the workspace (icon/banner/screenshots exist
  only as brand SVGs/PNGs outside the plugin). QA-NOTES.md admits:
  no `php -l`, no Plugin Check, no real WP+Woo install test, screenshots
  and `Tested up to` still owed.
- `Tested up to: 6.8` is stale for a Dec 2026 submission;
  `Requires at least: 6.0` conflicts with `Requires Plugins: woocommerce`
  (a WP 6.5+ header) — and makes all the "WooCommerce not active"
  fallback code dead. `Contributors: omnilertlab` must be the actual
  WP.org username or the listing/ownership breaks.
- Readme External Services says "Terms and privacy information … are
  published at https://accessproof.omnilert.tech" — the live landing has
  **no privacy, terms or refund page/link at all** (href audit: anchors,
  mailto, canonical only). That sentence is currently false, on the exact
  disclosure WP.org reviewers read first.
- `languages/` is empty, no `load_plugin_textdomain` (relies on WP.org
  language packs matching slug=text domain — true only if approved under
  this slug). No LICENSE file in zip. Free tier is genuinely complete
  locally (not trialware in structure), but the paid external service it
  upsells does not function (C1), which is its own guideline/misleading-
  claims problem.

### H8. Claim + funnel trust gaps that stop a $29 payment
- Landing: "Enforcement in the EU has already produced fines for missing
  statements and court orders with daily penalties" — no source, date,
  jurisdiction or link on the page. COPY.md itself flags these figures
  "**[verify before publishing]**"; the landing published them anyway.
  Claim grep is otherwise clean: "compliant/certified/violates/guarantee"
  appear only in negated disclaimers (landing, plugin, readme, COPY
  banned list), and the footer disclaimer is present (landing ×3,
  plugin footer, readme, llms.txt, scan JSON). The enforcement sentence
  and "hand to … an authority" are the unsubstantiated edge.
- "Cancel anytime; your evidence packs remain yours" and "Affiliates
  earn 30% recurring" with no terms, refund policy, privacy policy,
  affiliate signup or program terms anywhere reachable.
- No plugin download/install CTA or WP.org link on the landing (the free
  product is unobtainable), no sample evidence pack, no screenshots, no
  support/onboarding description. Static buy-button hrefs are `#pricing`;
  JS rewrites them to Polar — no-JS, reader-mode and crawler visitors
  get a dead loop. Prices are USD-only for an EU-law pitch with no
  tax/VAT note despite Polar being MoR. Polar checkout itself brands the
  seller "Omnilertlab" (casing mismatch with OmniLertLab).

---

## Medium

### M1. Grader accuracy: false passes and false fails
JS-rendered stores are judged on empty static HTML; statement detection
is English-leaning regex over link text/href; heading regex requires
matching close tags; `title`/dangling `aria-labelledby` pass as labels
(C2); duplicated alt unchecked; filename alt only caught when the whole
alt is a filename/generic token. Plugin and grader contradict each
other: empty alt is "missing" (issue) in the plugin but full-credit
"decorative" in the grader, so fixing per the plugin and re-grading (or
vice versa) whipsaws the merchant. Results cache for 1 h keyed by the
*initial* URL — fix your statement, re-scan, still told "fail" (cached);
redirect-target changes are masked the same way. Error states surface
raw codes to merchants (`upstream_status_522`, `fetch_timeout`,
`rate_limited`) with no actionable guidance; the URL input
(`type=url`, required) rejects bare `your-store.com` and JS never adds
a scheme.

### M2. Alt-draft and statement logic bugs
- Decorative images can never be "clean": empty alt is always an issue
  and approving an empty draft is skipped — no "intentionally decorative"
  path, so counts never reach zero honestly.
- Drafts use only `contexts[0]`: a shared image gets the first product's
  title/attributes, and approving writes the global attachment alt for
  every product using it, with no shared-use warning.
- Attribute drafting appends *all* attribute option values (e.g. every
  size) rather than the variation's; gallery "view N" numbering skips
  view 2 for the first gallery image and featured+first-gallery drafts
  can be identical, recreating the duplication being fixed. Fallback
  suffix "– product photo" is exactly the generic alt the tool claims
  to eliminate (and passes its own grader).
- Generated statement asserts "we re-check our catalog as products
  change" (merchant may not), omits too-long/broken-ref findings, says
  "published products" even when include-drafts is on and when the audit
  was truncated, and ships bracketed placeholders (contact email,
  enforcement body) that publish verbatim if the merchant doesn't edit.

### M3. XSS / headers: mostly held, small holes
Badge params are sanitised (script payload → inert SVG, CSP
`script-src 'none'`, nosniff). Scan-result reflection is escaped in
landing JS except `esc()` does not escape single quotes while status is
interpolated into a single-quoted class attribute — safe only because
status is a server-side enum today. Landing CSP nonce is per-request
(verified rotating) but the page is `Cache-Control: public, max-age=300,
s-maxage=3600`; any shared cache storing it reuses a known nonce.
`/health` leaks configuration state (which secrets are missing) to
unauthenticated callers — it told this gauntlet exactly where to push.

### M4. Landing UX/a11y (the accessibility product's own page)
- Dark-mode primary button: white on `#2F7DFF` = **3.82:1**, below WCAG
  AA 4.5:1 for 16 px bold text. (Light accent 6.15–6.70:1, muted
  6.94:1, warn 4.61:1, badge whites 5.02–6.47:1 — those pass.)
- Evidence table `<th>` has no `scope`; score bar `role=img` has a
  static label and no value; no skip link; result uses `aria-live` plus
  `scrollIntoView` (focus never moves); "Copy report link" announces
  "Copied" even when clipboard access fails/absent.
- 390 px risks from CSS: header brand ("AccessProof for WooCommerce" +
  mark) + "Free grader" CTA in a non-wrapping flex row; evidence table
  has no overflow wrapper; long unbroken scanned URLs/titles in findings
  and score-meta have no `overflow-wrap`, so a hostile/long URL can force
  horizontal scroll. Grader/pricing grids do collapse correctly.

### M5. Plugin contract/i18n polish
Worker↔plugin license contract mismatch (200 `not_configured` vs plugin
expecting 401/403/404 for invalid; QA-NOTES item 5 predicted this).
No `_n()` plurals anywhere ("%d product images" for 1 image), several
`sprintf` strings lack translator comments, statement detection is
English-only for an EU product (H6). Admin JS uses `alert`/`confirm`
with hardcoded English. `sanitize_email` silently blanks an invalid
contact email; license key `sanitize_text_field` may mangle keys with
unusual characters.

---

## Low

- Dead code/comments: "replace these four placeholders" above live Polar
  links; `TODO_POLAR` fallback retained and a unit test asserts its
  presence, so tests pass while enshrining placeholder behaviour.
- Badge accepts impossible dates (`9999-99-99`); sitemap lists only `/`;
  JSON-LD offers point at `/#pricing`, not checkout; no `og:image`.
- Plugin: `index.php` lacks the closing comment newline conventions are
  fine; uninstall multisite loop uses `get_sites` default cap (100) so
  large networks leak options; audit-lock transient is dead code.
- COPY.md affiliate maths ($8.70/$23.70) is correct arithmetic for a
  program that does not exist yet (H8).

---

## What held (verified, keep it)

SSRF literal-IP/encoded-IP/scheme/port/credential blocks and redirect
re-validation; webhook unsigned/forged/stale → 401; badge XSS inert;
security headers + CSP nonce on landing; disclaimer presence and
negated-only compliance language across landing/plugin/readme/COPY;
checkout links live at advertised prices; plugin nonces + capability
checks on all writes, consistent escaping, external-service disclosure
in Settings/readme structure; PHP files parse; zip matches source
exactly; grader on real sites is fast (~1 s) and limitations text is
genuinely honest (woocommerce.com 100/100, wordpress.org 80/100 —
statement not detected, gov.uk 100/100).

## Minimum gates before WP.org submission / paid launch

1. Paid fulfillment exists end-to-end (re-scan, drift, evidence) **or**
   paid plans/readme upsell are removed until it does; Polar token +
   Telegram configured; a $0 E2E purchase activates a license in the
   plugin and produces an evidence pack.
2. License bound to site + tier (unknown tier ≠ valid; empty status ≠
   valid; store limit enforced); plugin distinguishes not-configured/
   unreachable from invalid.
3. Badge/score integrity: signed, scan-bound badge (or no score badge);
   empty-alt and duplicated-alt no longer earn full credit; statement
   pass requires more than an href substring.
4. Analyser CPU-bounded (streaming/tokeniser or hard work budget +
   adversarial regression tests) and body-read deadline enforced;
   rate limiting that survives IP/colo rotation.
5. SSRF: block transition-embedding IPv6 and decide the DNS-rebinding
   story explicitly instead of relying on egress luck; Origin/content-
   type check or equivalent on scan; no auto-scan on `?url=` (or
   confirm-first).
6. Plugin: object-level capability checks (attachment/page/options),
   audit caching + variation-cap fix, statement detection beyond
   200 English pages, decorative-alt path, shared-image warning.
7. WP.org pack: Plugin Check + real WP/Woo install test, current
   `Tested up to`, screenshots/icon/banner in SVN assets, live privacy/
   terms/refund pages that the readme links to, enforcement claims
   sourced or removed.
