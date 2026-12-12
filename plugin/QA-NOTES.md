# QA notes — AccessProof for WooCommerce plugin v1.0.0

Date: 2026-12-12. No PHP binary on the VM and no php-parser available
offline, so no `php -l` was run. What was checked instead:

- Brace/paren/bracket balance with a string/comment-aware lexer:
  `{}` 207/207, `()` 1081/1081, `[]` 288/288, no unclosed blocks,
  single `<?php` open tag, no closing tag (WP convention).
- `node --check assets/admin.js` passes.
- Manual review of every `$_POST`/`$_GET` read: all unslashed and
  sanitized (`sanitize_text_field`, `sanitize_email`,
  `sanitize_textarea_field`, `sanitize_key`, `absint`, `map_deep`).
- All 4 admin-post handlers: capability check + `check_admin_referer`.
  All 5 render screens go through `page_header()` capability check.
- Echo audit: dynamic output escaped (`esc_html`, `esc_attr`,
  `esc_url`, `esc_textarea` equivalents, `wp_kses_post` for the
  generated statement preview); core-generated img tags and helper
  output that escapes internally are the only exceptions, each with a
  phpcs note.
- Only outbound call in the codebase: `wp_remote_post` to
  `https://accessproof.omnilert.tech/api/license/validate` (grep
  verified; no curl/file_get_contents/eval/base64).
- Claim-language grep: "compliant/violates/certifies" appear only in
  negated disclaimer sentences.
- readme.txt: short description 138 chars (limit 150), 5 tags,
  external-services section present, contributors `omnilertlab`.

## Still needs a real WordPress + WooCommerce install to verify

1. `php -l` / Plugin Check (WP.org) run — expect possible style
   warnings, fix before submission.
2. Activation with and without WooCommerce; menu capability for
   shop-manager role; `Requires Plugins: woocommerce` behaviour.
3. Audit correctness on a seeded catalog (missing / filename-only /
   duplicated / title-repeated, variation images, shared images,
   gallery positions) and performance at 1k+ products (audit runs on
   page load; 5,000 cap; consider transient caching if slow).
4. Alt-draft approve single + bulk writes; statement draft creation
   and slug collision when `accessibility-statement` already exists.
5. License validation against the live Worker contract:
   POST JSON `{license_key, site_url, plugin, version}` →
   `200 {valid: true, plan: "..."}` or 401/403/404 for invalid.
   Worker builder must match this contract or plugin must be updated.
6. Update `Tested up to:` in readme.txt to the actual tested WP
   version, and add screenshot-1..5.png + icon/banner to the WP.org
   SVN `assets/` folder (readme already lists 5 screenshots; remove
   the section if screenshots are not supplied).
7. Checkout-block store: confirm field-label check degrades to
   "Manual review" gracefully rather than erroring.
