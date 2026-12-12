# QA notes — AccessProof for WooCommerce plugin v1.0.0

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
5. License flow against the live Worker contract: validate
   `{license_key, site_url, plugin, version}` → valid / invalid /
   `not_configured` / unreachable, then register
   `{license_key, site_url}` → 2xx; valid-but-register-fails path.
   Worker must implement `/api/site/register` and return the
   `reason` values the plugin maps (`not_configured`, `not_found`,
   `expired`, `not_active`, `revoked`, `invalid`).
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
