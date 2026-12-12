=== AccessProof for WooCommerce ===
Contributors: omnilertlab
Tags: woocommerce, accessibility, eaa, wcag, alt text
Requires at least: 6.0
Tested up to: 6.8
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
* **Merchant-approved alt-text drafts** — draft text is built from each product name, its attributes and categories. You edit and approve per image, or in bulk. Nothing is written to your media library without your approval.
* **Accessibility statement check** — searches published pages, navigation menus (including footer locations) and widgets for an existing statement, and reports "detected" or "not detected" with the evidence and the coverage limits.
* **Honest statement generator** — builds a draft accessibility statement from your actual findings, listing known limitations and manual-review items. It never claims compliance. The draft is saved as a draft page for you to review, complete, publish and link from your footer.
* **Checkout and template basics** — checks what can be detected safely through WordPress and WooCommerce APIs: checkout page type (block or shortcode), whether checkout fields define labels, heading order in shop/product content, and empty-titled menu items. Anything that needs a rendered page (keyboard flow, contrast, error announcements, icon-button names) is marked "Manual review" instead of being guessed.

**What AccessProof never does**

* It never certifies or claims that a store is "compliant", and it never says a store "violates" a law. Findings are phrased as detected / not detected, with coverage stated.
* No overlay, no injected front-end scripts, no theme surgery.
* No tracking, no analytics, no account required for the free features.
* No external calls in the free tier. The single exception is optional license validation for the paid service, described under External Services below.

Continuous technical baseline monitoring. Not legal advice or a legal audit.

**Optional paid service**

The free plugin is complete on its own. If you want monitoring rather than one-off checks, an optional AccessProof subscription adds an external service: weekly re-scans of your public store, drift alerts when new products or images break your baseline, and dated evidence packs (findings, fixes, statement version, scan history and manual-review items) you can show to partners, marketplaces or regulators. Store is $29/month ($290/year) for one store; Agency is $79/month ($790/year) for five stores with white-label evidence reports. Details: https://accessproof.omnilert.tech

WooCommerce is a trademark of Automattic Inc. This plugin is not affiliated with or endorsed by Automattic or WooCommerce.

== External Services ==

This plugin connects to one external service, only for the optional paid subscription, and only when you act:

**AccessProof license validation** — https://accessproof.omnilert.tech
When you save a new license key in AccessProof → Settings, or press "Validate now", the plugin sends the license key and this site's home URL to `https://accessproof.omnilert.tech/api/license/validate` to check that the subscription covers this store. No catalog, customer, order or personal data is sent by this plugin. If the service is unreachable, the plugin fails gracefully and all free features keep working.

The paid monitoring service itself (weekly re-scans and evidence packs) runs on AccessProof servers and fetches your store's public pages, as described at https://accessproof.omnilert.tech. It does not require this plugin to send your catalog anywhere.

Terms and privacy information for the service are published at https://accessproof.omnilert.tech.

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

Published products by default (featured, gallery and variation images), with an option to include drafts and private products. Counts are per unique image, so one image reused by several products is counted once. Very large catalogs are capped at 5,000 products and 5,000 variation images per run, and the screen says so when that happens. Theme templates, PDFs and third-party content are outside this check.

= Why does the statement check say "not detected" when I have a statement? =

The check searches published pages, menus (including footer locations) and widgets. A statement that only exists in a theme template, a PDF or an external page will not be seen. Link your statement from your footer menu so customers, auditors and this check can find it.

= Does the free plugin send my data anywhere? =

No. Free checks run locally against WordPress and WooCommerce APIs. The only outbound request the plugin can make is license validation for the optional paid service, when you enter a key or press "Validate now", sending only the key and your site's home URL. There is no tracking.

= What does the paid service add? =

Weekly re-scans of your public store, drift alerts when new products or images break the baseline you fixed, and dated evidence packs recording findings, fixes, statement version, scan history and manual-review items. Agency adds five stores and white-label reports. The free plugin's local features are not locked or time-limited.

= Who can use the plugin screens? =

Users with the `manage_woocommerce` capability (shop managers and administrators) while WooCommerce is active, otherwise administrators (`manage_options`). Every write requires that capability plus a nonce.

= What happens when I uninstall? =

Plugin settings and license-validation state are deleted. Alt text you approved and any statement page you generated are your store's content and are kept.

== Screenshots ==

1. Catalog audit dashboard with counts and the prioritised fix list.
2. Alt-text drafts with editable suggestions and per-image or bulk approval.
3. Accessibility statement check and honest draft generator with preview.
4. Checkout and template basics, with manual-review items clearly marked.
5. Settings, including the optional license key and external-service disclosure.

== Changelog ==

= 1.0.0 =
* Initial release: catalog alt-text audit (missing, filename-only, duplicated, title-repeated), merchant-approved alt-text drafts, accessibility statement detection and honest draft generator, checkout/template basics with explicit manual-review items, optional paid-service license validation with full external-service disclosure.

== Upgrade Notice ==

= 1.0.0 =
Initial release. Run AccessProof in wp-admin to audit your catalog and check for an accessibility statement.
