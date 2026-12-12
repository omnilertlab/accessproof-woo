=== AccessProof for WooCommerce ===
Contributors: omnilertlab
Tags: woocommerce, accessibility, eaa, wcag, alt text
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 7.4
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Audit WooCommerce product image alt text, check for an accessibility statement, and generate an honest draft statement from real findings.

== Description ==

AccessProof for WooCommerce helps store owners find and fix the accessibility gaps that automated catalog checks can actually prove — and is honest about everything they cannot.

European accessibility expectations (including the European Accessibility Act, which has applied to e-commerce services since 28 June 2025) make two things matter for WooCommerce stores: product information that screen-reader users can actually reach, and a published, accurate accessibility statement. AccessProof works on both, inside wp-admin, with no account and no tracking.

**What the free plugin does**

* **Catalog alt-text audit** — scans published products (featured, gallery and variation images) and counts missing alt text, filename-only alt text (for example `IMG_2041`), duplicated alt text shared across images, and alt text that just repeats the product title. Results are a prioritised fix list, highest impact first.
* **Merchant-approved alt-text drafts** — draft text is built from each product name, its attributes and categories. You edit and approve per image, or in bulk. Nothing is written to your media library without your approval. Purely decorative images can be marked as intentionally decorative (empty alt), so they stop counting as missing, and images shared by several products are flagged before you approve, because alt text lives on the attachment and applies everywhere it is used.
* **Accessibility statement check** — searches published pages (targeted title/slug search plus common statement slugs, so stores with far more than 200 pages are covered), navigation menus (including footer locations), template parts and widgets for an existing statement. "Detected" requires a strong match (a statement slug, a statement/policy title, or a link to one); a page or link that merely mentions "accessibility" is listed separately as a possible reference and does not count. Detection uses English terms only ("accessibility" / "accessibility statement"), so a statement published only under a non-English title or slug will be missed — the screens say so.
* **Honest statement generator** — builds a draft accessibility statement from your actual findings, listing known limitations and manual-review items. It never claims compliance. The draft is saved as a draft page only and is not publish-ready: it starts with a visible checklist and [bracketed placeholders] that must be replaced (and the checklist deleted) before you publish and link it from your footer.
* **Checkout and template basics** — checks what can be detected safely through WordPress and WooCommerce APIs: checkout page type (block or shortcode), whether checkout fields define labels, heading order in shop/product content, and empty-titled menu items. Anything that needs a rendered page (keyboard flow, contrast, error announcements, icon-button names) is marked "Manual review" instead of being guessed.

**What AccessProof never does**

* It never certifies or claims that a store is "compliant", and it never says a store "violates" a law. Findings are phrased as detected / not detected, with coverage stated.
* No overlay, no injected front-end scripts, no theme surgery.
* No tracking, no analytics, no account required for the free features.
* No external calls in the free tier. The only exceptions are optional license validation and site registration for the paid founding pilot, described under External Services below.

Continuous technical baseline monitoring. Not legal advice or a legal audit.

**Optional paid service (founding pilot)**

The free plugin is complete on its own. An optional paid AccessProof subscription is currently a founding pilot: monitoring (weekly re-scans of your public store and drift alerts when new products or images break your baseline) and dated evidence packs (dated findings, coverage, scan history and manual-review items) are being onboarded store by store for founding-pilot customers and are not yet a fully automated, self-serve service. Do not subscribe expecting instant automated monitoring — founding-pilot activation is arranged with you after your license validates and your site registers, at which point the plugin saves your private evidence-pack link in wp-admin (Settings and the AccessProof dashboard, administrators only) and offers a "Run scan now" button for on-demand scans. Store is $29/month ($290/year) for one store; Agency is $79/month ($790/year) for five stores. Details: https://accessproof.omnilert.tech

WooCommerce is a trademark of Automattic Inc. This plugin is not affiliated with or endorsed by Automattic or WooCommerce.

== External Services ==

This plugin connects to one external service, only for the optional paid founding-pilot subscription, and only when a site administrator acts:

**AccessProof license validation** — https://accessproof.omnilert.tech
When an administrator saves a new license key in AccessProof → Settings, or presses "Validate now", the plugin sends the license key and this site's home URL to `https://accessproof.omnilert.tech/api/license/validate` to check that the subscription covers this store.

**AccessProof site registration** — https://accessproof.omnilert.tech
After a license validates, if this site is not already registered, the plugin sends the license key, this site's home URL and the site admin email to `https://accessproof.omnilert.tech/api/site/register` to register the store for founding-pilot onboarding and retrieve the private evidence-pack link, which is stored in wp-admin and shown only to administrators. Re-validating an already-registered site does not re-register and does not change the evidence-pack link; the link only changes if an administrator explicitly presses "Rotate evidence link" (which invalidates the old link) or the registered site URL changes. If registration fails, validation still counts and registration is retried on the next "Validate now" because the site is not registered yet.

**AccessProof on-demand scan** — https://accessproof.omnilert.tech
When an administrator presses "Run scan now", the plugin sends the license key and this site's home URL to `https://accessproof.omnilert.tech/api/site/scan-now`. The service scans the public storefront page, stores the dated result in the evidence pack, and returns the score and any drift, which the plugin displays.

**AccessProof site status (drift notices)** — https://accessproof.omnilert.tech
Once a site is registered, the plugin checks `https://accessproof.omnilert.tech/api/site/status` (license key and home URL) at most once every 6 hours when an administrator loads wp-admin, caching the result, so it can show an admin notice if the baseline score has drifted. No check is made before registration or for non-administrator users.

No catalog, customer, order or personal data beyond the site admin email at registration is sent by this plugin, and there is no tracking. If the service is unreachable or not yet fully configured, the plugin says so distinctly (it does not report your key as invalid) and all free features keep working.

**Free web grader** — https://accessproof.omnilert.tech
The website offers a separate free grader that checks a public store URL you type into the website. This plugin does not call the grader and sends it nothing; it only links to the website.

Founding-pilot monitoring (weekly re-scans and evidence packs), once activated for your store, runs on AccessProof servers and fetches your store's public pages, as described at https://accessproof.omnilert.tech. It does not require this plugin to send your catalog anywhere.

Terms: https://accessproof.omnilert.tech/terms
Privacy: https://accessproof.omnilert.tech/privacy

== Installation ==

1. Install and activate WooCommerce if it is not already active.
2. Upload the plugin via Plugins → Add New → Upload Plugin, or install it from the WordPress.org directory, then activate it.
3. Open **AccessProof** in wp-admin to see the catalog audit and prioritised fix list.
4. Review drafts under **AccessProof → Alt-text drafts** and approve the ones that accurately describe each image.
5. Check **AccessProof → Statement**, generate a draft if needed, review it, publish it, and link it from your footer.
6. Work through **AccessProof → Checkout & templates** manual-review items on your live store.

No account, API key or configuration is required for the free features.

== Frequently Asked Questions ==

= Does AccessProof make my store EAA or WCAG compliant? =

No, and be wary of any tool that promises that. AccessProof detects specific, provable issues (mainly catalog alt text and statement presence), helps you fix them, and keeps an honest record. Full accessibility also needs manual testing: keyboard navigation, focus visibility, contrast, checkout errors with a screen reader, PDFs and third-party embeds. The generated statement lists those items rather than hiding them.

= Will it change my products automatically? =

No. Alt-text drafts are suggestions built from product names, attributes and categories. Nothing is written until you approve it, per image or in bulk, and you can edit every draft first. Always check a draft against the actual photo — a draft cannot see the image.

= What exactly is scanned? =

Published products by default (featured, gallery and variation images), with an option to include drafts and private products. Counts are per unique image, so one image reused by several products is counted once, and shared images are flagged. Results are cached and refresh automatically when products or images change (or via the "Refresh audit now" button). Very large catalogs are capped at 5,000 products and 5,000 variations scanned per run — variations count with or without images — and the screen says clearly when results are truncated and therefore partial. Issue rows are built in memory within those caps (stored product contexts per image are capped, with exact use counts) and shown 50 per page; results are cached for 6 hours and refresh when products or images change. Theme templates, PDFs and third-party content are outside this check.

= Why does the statement check say "not detected" when I have a statement? =

The check searches published pages (targeted title/slug search plus common statement slugs, not just the first 200 pages), menus (including footer locations), template parts and widgets, and "detected" requires a strong match: a statement slug, a statement/policy title, or a link to one. A page that merely mentions "accessibility" is shown as a possible reference, not a detected statement, and a statement page with an unrelated title and slug that nothing links to will be missed. Detection uses English terms only ("accessibility" / "accessibility statement"), so a statement published only under a non-English title or slug (for example Barrierefreiheit or accessibilité) will be missed, as will one that only exists in a theme template, a PDF or an external page. Link your statement from your footer menu so customers, auditors and this check can find it.

= Does the free plugin send my data anywhere? =

No. Free checks run locally against WordPress and WooCommerce APIs. The only outbound requests the plugin can make are for the optional paid founding pilot: license validation when an administrator enters a key or presses "Validate now" (key and home URL); site registration after a valid license if the site is not already registered (key, home URL and site admin email); an on-demand scan when an administrator presses "Run scan now" (key and home URL); evidence-link rotation when an administrator explicitly requests it; and, once registered, a site-status check for drift notices at most once every 6 hours (key and home URL). There is no tracking. See External Services above.

= What does the paid service add? =

It is currently a founding pilot. Monitoring (weekly re-scans of your public store and drift alerts when new products or images break the baseline you fixed) and dated evidence packs recording dated findings, coverage, scan history and manual-review items are being onboarded store by store for founding-pilot customers; it is not yet a fully automated, self-serve service, and activation is arranged with you after registration. Agency covers five stores; Store covers one store (www and apex forms of your domain count as the same store). The free plugin's local features are not locked or time-limited.

= Who can use the plugin screens? =

Users with the `manage_woocommerce` capability (shop managers and administrators) while WooCommerce is active, otherwise administrators (`manage_options`), can view the screens and run audits. Writes need more: alt-text approval requires `edit_post` on each attachment, creating the draft statement page requires `edit_pages`, adding, replacing, removing or validating the license key, viewing the evidence-pack link, running an on-demand scan and rotating the evidence link all require `manage_options`. Every write also requires a nonce.

= What happens when I uninstall? =

Plugin settings, license-validation/registration state (including the stored evidence-pack link) and cached audit/statement/status results are deleted (including on multisite networks of any size). Alt text you approved, decorative markings and any statement page you generated are your store's content and are kept.

== Screenshots ==

1. Catalog audit dashboard with counts and the prioritised fix list.
2. Alt-text drafts with editable suggestions and per-image or bulk approval.
3. Accessibility statement check and honest draft generator with preview.
4. Checkout and template basics, with manual-review items clearly marked.
5. Settings, including the optional license key and external-service disclosure.

== Changelog ==

= 1.0.0 =
* Initial release: catalog alt-text audit (missing, filename-only, duplicated, title-repeated, too-long) with transient caching and honest truncation reporting, merchant-approved alt-text drafts with decorative marking and shared-image warnings, accessibility statement detection (targeted search beyond the first 200 pages; English terms only) and honest draft generator with a do-not-publish checklist, checkout/template basics with explicit manual-review items, object-level capability checks, and optional paid founding-pilot license validation/site registration (evidence-pack link stored and shown to administrators only, re-validation never rotates it, explicit rotation with warning, on-demand scan, 6-hour-cached drift admin notices, per-reason license messages) with full external-service disclosure.

== Upgrade Notice ==

= 1.0.0 =
Initial release. Run AccessProof in wp-admin to audit your catalog and check for an accessibility statement.
