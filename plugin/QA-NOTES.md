# QA notes — AccessProof for WooCommerce plugin v1.0.0

## Gauntlet round 2 fixes (2026-12-12, worker B2 — plugin only)

- **Install evidence (reconciled):** WP Playground activation proof —
  WordPress 7.2 + WooCommerce, plugin activates OK (parent-verified
  12 Dec 2026). That is activation only: a seeded-catalog audit run
  (counts, drafts, statement check, capability matrix) is **still
  owed**, as are `php -l` (no PHP binary in sandbox; `php-parser`
  parse check used, all PHP files pass) and a Plugin Check run.
- **H1 evidence link:** `register_site()` now parses and stores
  `evidence_url` + token state (`evidence_token_state`,
  `registered_site_url`, issued/rotated timestamps) in the license
  option; only links on `https://accessproof.omnilert.tech/evidence/…`
  are stored/shown. Link displayed in Settings (open button + copyable
  field) and on the dashboard, **manage_options only** in both places.
  "Validate now" registers **only** when unregistered for the current
  site (www/apex and http/https count as the same site; a legacy
  registered state with no stored link registers once to retrieve it)
  and never rotates a shared link. Explicit "Rotate evidence link"
  button (Settings, manage_options + nonce, visible warning + JS
  confirm) is the only rotation path; failed rotation preserves the
  old link. Registration now includes `admin_email`. Changing the
  license key clears the previous registration/evidence state;
  removing the key deletes it. "Run scan now" button (dashboard +
  Settings, manage_options + nonce) POSTs `{license_key, site_url}`
  to `/api/site/scan-now` and shows score/coverage/drift (notice +
  stored last-scan summary). Drift admin notice: `admin_notices`,
  administrators only, registered sites only, GET
  `/api/site/status` cached in a 6h transient (failures cached too;
  cleared on validate/register/rotate/scan). Key sent in
  `Authorization: Bearer`/`X-AccessProof-License` headers first, with
  one query-parameter retry if the service reports missing
  credentials — parent/Worker owner should confirm the status
  endpoint's auth contract and drop the fallback if headers are
  accepted.
- **H3 readme claims:** paid evidence pack now described everywhere
  (description + FAQ) as dated findings, coverage, scan history and
  manual-review items. No white-label, fixes or statement-version
  promises remain in the plugin. Founding-pilot framing kept.
  External Services now also discloses admin email at registration,
  scan-now, rotation and the 6-hourly status check. Screenshots:
  readme still lists 5 (parent generates PNGs for SVN `assets/`).
  `Contributors: omnilertlab` unchanged (parent verifies the WP.org
  username).
- **M3 license messages:** per-reason copy + stored status/message for
  `activation_limit_reached` (Store 1 / Agency 5, www/apex = same
  store, retrying will not help, move/upgrade/contact paths),
  `unknown_benefit`, `storage_not_configured`/`storage_error`,
  `not_configured`/`benefit_mapping_not_configured`, `expired`,
  `revoked`, `not_active`/`unknown_status`, `rate_limited`,
  `unreachable`/`upstream_*`, `invalid`/`not_found`. No generic
  infinite-retry copy remains for terminal states.
- **M4 statement/audit residuals:** statement detection is tiered —
  "detected" needs a strong match (known slug, statement/policy
  title/label, link to a statement slug, or accessibility-titled page
  whose content names the statement); mere "accessibility" mentions
  are listed as possible references, not counted. Page lookup no
  longer LIKE-scans `post_content` across all pages (title/slug query
  + common slugs; content inspected for candidates only; template
  parts still content-searched, bounded post type). Audit rows:
  per-row product-ID sample capped at 10 with exact/lower-bound
  product count labelled in the shared-image warning, full image map
  freed before caching, pagination windowed (no 100-link page list).
  Materialisation limit documented in code + readme FAQ: rows are
  built in memory bounded by the 5,000/5,000 caps and rendered
  50/page; the 6h transient bounds frequency, not peak memory.
- Zip rebuilt from source and verified byte-identical (see below).

Date: 2026-12-12 (gauntlet fix pass, worker B — plugin only).
PHP syntax: `php-parser` (npm, installed in /tmp) parses all PHP files
(`accessproof-woo.php`, `uninstall.php`, `index.php`,
`languages/index.php`). That is **not** `php -l` and not a WordPress
install test. `node --check assets/admin.js` passes. WordPress current
version verified live via `api.wordpress.org/core/version-check/1.7/`:
**7.2** → readme `Tested up to: 7.2`, `Requires at least: 6.5`
(`Requires Plugins: woocommerce` header needs WP 6.5+; plugin header
updated to match).

## Gauntlet findings fixed in the plugin

- **H5 capabilities:** screens/audit stay `manage_woocommerce` (shop
  managers can read/audit), but alt writes now require `edit_post` on
  each attachment (UI disables uneditable rows), statement draft
  creation requires `edit_pages` (UI explains + disables), and license
  add/replace/clear/validate require `manage_options` (field disabled
  for non-admins; handler rejects with a notice). Nonces unchanged.
- **H6 performance:** audit + statement results transient-cached 6h,
  invalidated on product/variation/attachment/page/template-part
  save/trash/delete, relevant meta changes, menu/widget option
  changes, scope-setting change, and alt/statement writes; manual
  "Refresh audit now" / "Re-check statement" buttons (nonce + cap).
  Coverage line shows generated time + "(cached)". `product_context()`
  no longer calls `wc_get_product()` per product/variation parent:
  per-request context cache + batch `_prime_post_caches()` for
  products, attachments, variations and parents; attributes read from
  `_product_attributes` meta (single-valued only — multi-valued option
  lists no longer pollute drafts). Variation cap now counts **every**
  variation scanned (imageless included); coverage shows variations
  scanned vs with-images and a bold truncation warning. Stored
  contexts per image capped at 10 (exact `context_count`/`product_ids`
  retained).
- **H6/M5 statement check:** first-200-pages scan replaced by targeted
  `$wpdb` title/slug/content LIKE query (evidence capped 50) + common
  slugs (`accessibility`, `accessibility-statement`,
  `accessibility-policy`, `accessibility-information`,
  `statement-of-accessibility`) + FSE template parts. English-only
  detection limit stated on dashboard, statement screen and readme.
- **M2 alt drafts/statement:** decorative option (Approve + Decorative
  → empty alt + `_accessproof_decorative` meta, counted as
  "Intentionally decorative", not missing; writing real alt clears
  the mark). Shared-image warning (dashboard + drafts) with exact
  product count and "draft based on first product" note. Gallery
  view numbering fixed (view 1 = featured when present; gallery
  drafts always carry view N so featured/first-gallery drafts differ);
  generic "product photo" fallback replaced. Statement draft starts
  with a red DO-NOT-PUBLISH checklist, placeholders are `<strong>`
  [bracketed], preview carries a warning banner, button says
  "draft only — not publish-ready", `_accessproof_placeholders_pending`
  meta set. Statement no longer asserts "we re-check as products
  change" (now "aim to"), includes too-long + broken-ref limitations,
  truncation limitation, and scope-accurate counts (drafts/private
  when enabled). `_n()` plurals in statement limitations; admin JS
  strings localized via `wp_localize_script`; invalid contact email
  now errors instead of silently blanking; license key sanitization
  preserves key characters (strips whitespace/control only).
- **C1/H2/M5 license UX (plugin side):** `not_configured` (reason or
  HTTP 503) and `unreachable` are distinct from `invalid`, with
  "does not mean your key is wrong" copy in handler messages, notices
  and the settings status line. On valid license the plugin POSTs
  `{license_key, site_url}` to `/api/site/register` (graceful failure:
  valid-but-unregistered notice + retry on "Validate now";
  registration state stored). All paid copy (settings, notices,
  readme description/FAQ/external services) now says **founding
  pilot**: monitoring/evidence being onboarded store by store, not
  yet fully automated/self-serve, do not subscribe expecting instant
  automated monitoring. No "are active" claims remain.
- **H7 WP.org pack:** `Tested up to: 7.2`, `Requires at least: 6.5`,
  `license.txt` (GPLv2, fetched from gnu.org) added, short description
  138 chars (≤150), terms/privacy links point to
  `https://accessproof.omnilert.tech/terms` and `/privacy` (readme +
  settings disclosure), External Services covers license validate,
  site register and the separate free web grader (plugin sends it
  nothing). Screenshots: readme keeps the 5 listed — **parent must
  supply screenshot-1..5.png (+ icon/banner) in SVN `assets/` or
  remove the section before submission.** `load_plugin_textdomain`
  added; `languages/index.php` silence file. Uninstall: multisite
  `get_sites(number => 0)` (no 100-site cap), deletes audit/statement
  transients too.

## Still needs a real WordPress + WooCommerce install to verify

1. `php -l` + WP.org Plugin Check run; fix any style/security warnings.
2. Activation with/without WooCommerce; `Requires Plugins` behaviour
   on WP 6.5–7.2; shop-manager vs editor vs admin capability matrix
   (audit read, alt approve own/other attachments, statement create,
   license change) — the new object-level checks are code-reviewed
   only.
3. Audit correctness on a seeded catalog (missing / filename-only /
   duplicated / title-repeated / too-long / decorative / shared /
   gallery views / variation images), transient cache hit + every
   invalidation hook, refresh buttons, and timing at 1k–5k products
   and >5k imageless variations (truncation notice).
4. Statement check: >200 pages with statement beyond page 200,
   common-slug page, FSE footer template part, non-English statement
   (expected miss), draft creation + slug collision, checklist/
   placeholder rendering in the block editor.
5. License flow against the live Worker contract (round 2): validate
   → valid registers once and stores the evidence link; second
   "Validate now" must NOT rotate it; explicit rotate must issue a
   new link and kill the old; scan-now returns score/drift; status
   endpoint auth contract (headers vs query) confirmed and drift
   notice fires on a regressed scan; per-reason messages for
   activation-limit / unknown-benefit / storage / not-configured /
   unreachable. Seeded-catalog audit still owed (see top).
6. Parent-supplied WP.org assets: screenshot-1..5.png, icon, banner;
   confirm `Contributors: omnilertlab` is the real WP.org username;
   confirm `/terms` and `/privacy` pages are live before submission.
7. Checkout-block store: field-label check degrades to "Manual
   review" gracefully.

## Remaining risks (plugin scope)

- Statement LIKE query over `post_content` can be slow on very large
  posts tables; mitigated by 6h transient cache, not eliminated.
- Audit rows are still fully materialised (then paginated 50/page);
  transient caching bounds how often, not peak memory at the 5k/5k cap.
- Decorative marking has no in-plugin unmark UI (image leaves the
  issue list); writing alt text via Media Library does not clear
  `_accessproof_decorative` — audit only treats it as decorative while
  alt is empty, so a later alt still counts normally.
- Paid founding-pilot fulfilment itself is Worker/parent scope; the
  plugin now describes it honestly but cannot deliver it.
