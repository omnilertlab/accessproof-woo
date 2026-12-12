# AccessProof Worker

Single plain-JS Cloudflare Worker (no build step): landing page with
zero-login grader, scan API, Polar license validation bound to registered
sites, paid fulfillment MVP (registration, on-demand scan, dated evidence
pages, weekly re-scan endpoint), signed badge, legal pages,
`llms.txt` / `robots.txt` / `sitemap.xml`.

**Checkout CTAs are intentionally pulled** (founding-pilot mailto only).
Do not re-add Polar buy links until fulfillment passes QA end-to-end.

Claim rule everywhere: findings are detected / not detected with coverage
and limitations; scores are capped when alt text or form labels could not
be sampled. Footer: "Continuous technical baseline monitoring. Not legal
advice or a legal audit."

## Routes

| Route | Method | Notes |
|---|---|---|
| `/` | GET, HEAD | Landing + grader (light/dark, nonce CSP, JSON-LD, no shared cache) |
| `/terms` `/privacy` `/refunds` | GET, HEAD | Entity, Polar as merchant of record, 14-day refund, claim limits |
| `/og.svg` | GET, HEAD | 1200×630 share card (`og:image`) |
| `/api/scan` | POST `{url}` | Same-origin + `application/json` only; SSRF-guarded fetch; 256 KB analysed cap (truncation disclosed); success cached 15 min, failures 60 s; rate-limited (below); returns signed `badge_url` or `null` |
| `/api/license/validate` | POST `{license_key, site_url}` | Polar validation + site activation (Store 1 site, Agency 5). Unknown benefit / empty status / no D1 ⇒ `valid:false` with a distinct `reason` |
| `/api/site/register` | POST `{license_key, site_url, admin_email?}` | Registers store for monitoring, stores `admin_email` for drift alerts, returns `evidence_url` (derived deterministically from license+site when a server secret is set, so re-registering returns the same link; random + rotating otherwise) |
| `/api/site/scan-now` | POST `{license_key, site_url}` | License-authenticated on-demand scan; result stored; drift vs previous scan reported, persisted on the site row, and emailed to the registered admin/customer email when `POSTMARK_TOKEN` is set (skipped, never faked, otherwise) |
| `/api/site/status` | GET `?license_key&site_url` or POST JSON (preferred) | Last score/coverage/scan time, persisted drift alert + message, `active` state and `evidence_url` for the plugin admin notice. Does not consume an activation slot |
| `/api/internal/rescan-all` | POST, `Authorization: Bearer <INTERNAL_RESCAN_SECRET>` | Weekly re-scan of registered sites (oldest first, `{"limit":20}` max 50). Each license is first re-validated against Polar (when `POLAR_ACCESS_TOKEN` is set and a Polar license/subscription id was captured at validation); revoked/expired/cancelled licenses and tier-downgrade excess sites are deactivated and not scanned. VM loop calls this — see below |
| `/evidence/:token` | GET | Dated evidence pack: latest findings, coverage, scan history, limitations, manual-review items. `noindex`, `no-referrer`, token stored hashed |
| `/evidence/sample` | GET, HEAD | Labelled sample generated from a real scan of woocommerce.com (2026-12-12), with a refresh note: the sample is regenerated periodically and will drift from a fresh scan. Evidence packs contain dated findings, coverage and scan history only |
| `/webhooks/polar` | POST | Standard Webhooks only (id + timestamp window + `v1,` HMAC); plain-HMAC fallback removed; idempotent via D1 `webhook_events` → Cache API → in-isolate set; Telegram `[ACCESSPROOF] 💸 SALE` alert on `order.created`/`subscription.created`; `subscription.canceled`/`subscription.revoked`/`order.refunded` (and license revocation) deactivate monitoring for sites matched by stored Polar customer id/email, subscription id or license id (evidence pages stay readable; unmatched events report `deactivated: 0`) |
| `/badge.svg?score&date&host&cov&sig` | GET, HEAD | **Signed only.** HMAC-SHA256 over score+date+host+coverage with `BADGE_SECRET`. No secret ⇒ 503; bad/missing signature ⇒ 403. Forged `score=100` fails. Full score is issued only at coverage ≥75% with ≥1 image sampled; below that the signed badge shows a coverage-capped score (`min(score, coverage)`) |
| `/health` | GET, HEAD | `{ok, version}` only — no configuration state |
| `/llms.txt`, `/robots.txt`, `/sitemap.xml`, `/favicon.ico` | GET, HEAD | AEO/SEO basics; favicon is the shield mark, not a score badge |

## Parent deploy checklist (not done by the worker author)

1. **D1**: create + bind as `DB`, apply `schema.sql`:
   ```sh
   wrangler d1 create accessproof
   wrangler d1 execute accessproof --remote --file=schema.sql
   ```
   Until `DB` is bound, license validation/registration/scan-now fail
   closed with `storage_not_configured` (never `valid:true`). On an
   existing database the Worker also attempts the round-2
   `ALTER TABLE` column migrations itself on first D1 use per isolate
   and degrades gracefully if they are missing; applying the updated
   `schema.sql` is still the canonical record.
2. **Secrets** (`wrangler secret put`, never in chat/files):
   `POLAR_ACCESS_TOKEN`, `POLAR_WEBHOOK_SECRET` (must be `whsec_…`),
   `BADGE_SECRET` (long random; badge route is 503 until set),
   `INTERNAL_RESCAN_SECRET` (long random; weekly loop bearer),
   `TELEGRAM_BOT_TOKEN` (sale + drift alerts). Optional:
   `POSTMARK_TOKEN` (customer drift-alert email; without it drift
   email is skipped and reported skipped, never faked),
   `POSTMARK_FROM` (defaults to `hi@omnilert.tech`),
   `EVIDENCE_TOKEN_SECRET` (evidence-token derivation; falls back to
   `BADGE_SECRET`, then `INTERNAL_RESCAN_SECRET`).
3. **Vars**: `POLAR_ORGANIZATION_ID` (required — validation fails closed
   without it) and `POLAR_BENEFIT_TIERS` JSON mapping benefit id →
   `store`/`agency` (required; unknown benefit ⇒ invalid).
4. Point the Polar webhook at `https://<host>/webhooks/polar` for
   `order.created`, `subscription.created`, `subscription.canceled`,
   `subscription.revoked` and `order.refunded` (the last three stop
   monitoring for matched sites).
5. Custom domain `accessproof.omnilert.tech` (route in `wrangler.toml`).
6. Create/push the GitHub repo the landing links to
   (`github.com/omnilertlab/accessproof-woo`) or update the link.
7. `node test.mjs` must pass before/after deploy (46 tests).

`deploy.py` uploads via the CF API with `keep_bindings` for
`secret_text` + `d1`, so redeploying does not wipe secrets or the D1
binding. If `STATE.json` gains `d1_database_id`, it also sends the D1
binding explicitly.

## Weekly re-scan (VM loop, 0 Cron Triggers)

Customer license keys are stored only as hashes, so the loop cannot (and
must not) replay them against `/api/site/scan-now`. Instead the VM loop
calls the internal endpoint weekly with the bearer secret. The Worker
first re-validates each license against Polar using the license/
subscription id captured at validation time (when `POLAR_ACCESS_TOKEN`
is set): revoked, expired or cancelled licenses deactivate their sites
without scanning, and a tier downgrade deactivates excess sites.
Licenses with no stored Polar identifier (registered before capture
existed) or Polar outages are reported as `skipped`/`unknown` and still
scanned, so an upstream failure cannot silently stop a paying
customer's service. Remaining sites are re-scanned oldest-first, each
scan is stored, drift is persisted on the site row for
`/api/site/status`, and a drift alert fires to Telegram and — when
`POSTMARK_TOKEN` is set and an admin/customer email is on file — by
email to the customer, when a score drops ≥10 points or a previously
passing check regresses:

```sh
curl -s -X POST https://accessproof.omnilert.tech/api/internal/rescan-all \
  -H "Authorization: Bearer $INTERNAL_RESCAN_SECRET" \
  -H "Content-Type: application/json" -d '{"limit":20}'
```

Call repeatedly until `results` is empty/short if there are >20 sites.
Customers/agencies can also trigger `/api/site/scan-now` with their own
license key at any time (30/day per key).

## Guardrails honoured

- 0 new Cloudflare Cron Triggers, 0 KV writes (Cache API only). D1 is
  used for licenses/sites/scans/webhook events once bound.
- **Score integrity**: empty `alt=""` counts as missing unless marked
  decorative (`role="presentation"`/`"none"` or `aria-hidden="true"`);
  if *every* sampled image is marked decorative, alt is treated as
  unsampled (info, coverage drops, score capped) rather than a free
  pass. Duplicated alt earns credit once, and suffix-numbered
  near-duplicates ("Red widget 0…49") count as duplicates. `title`
  alone is not a label; `aria-labelledby` must resolve to existing
  non-empty elements. Statement detection requires a statement-like
  target path — a link labelled "Accessibility statement" pointing at
  `/sale` or `/blog/accessibility` does not count. Renormalised scores
  are capped (−10 per unsampled alt/labels check), coverage % is shown
  next to every score, and signed badges carry the full score only at
  coverage ≥75% with ≥1 image sampled (coverage-capped score below
  that). Evidence packs contain dated findings, coverage and scan
  history — no other contents are promised anywhere in the Worker.
- **CPU bounds**: analysed HTML hard-capped at 256 KB (larger pages
  truncated + disclosed); single-pass linear noise stripper (the
  previous re-search-per-block version was quadratic: 20,000 comments
  took ~9.6 s) plus a linear-time tag scanner with bounded
  inner-content windows and per-check sample caps. Adversarial
  regression tests (20k comments, 10k svg/script blocks, 20k tiny
  blocks) each run in <200 ms locally. One 8 s deadline covers
  redirects **and** body drip. Failures cached 60 s. `?url=` only
  prefills the grader form — it never auto-scans.
- **SSRF**: http/https only, default ports only, no URL credentials;
  private/reserved/loopback/link-local/metadata blocked incl.
  integer/hex/octal and IPv4-mapped forms; NAT64 (`64:ff9b::/96`,
  `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`) and SIIT
  (`::ffff:0:0/96`) blocked wholesale; known wildcard-DNS suffixes
  (nip.io, sslip.io, xip.io, localtest.me, lvh.me, …) and hostnames
  embedding a private IPv4 (dotted or dashed) blocked; redirects
  re-validated (cap 3); identifying User-Agent with `hi@omnilert.tech`.
  **Residual limit, honestly**: Workers `fetch` resolves DNS itself and
  offers no address pinning, so a hostname whose DNS answer is a private
  address (rebinding / attacker-controlled zone) cannot be fully
  excluded in code. Literal/encoded/transition/wildcard forms are
  blocked; Cloudflare egress rules are the backstop for the rest.
  Arbitrary public-URL GET is inherent to a URL grader.
- **Rate limits** (fixed-window, hashed identities): scan 10/hr per IP
  hash + 15/hr per target host (cache hits exempt from the host cap),
  license 20/hr per IP and per key hash, register/status 20/hr per IP,
  scan-now 20/hr per IP + 30/day per key, evidence 60/hr per IP. When
  D1 is bound, counters are D1-backed (`rate_counters`, atomic
  increment) so they hold across colos; without D1 the Cache API
  counter (per-datacentre, read-modify-write racy, in-isolate backup)
  is the fallback and IP/colo rotation can exceed nominal caps. 0 KV
  writes either way.
- **License binding**: activation is stored in D1 keyed by SHA-256 of
  the key; caps enforced per tier (Store 1, Agency 5) with an atomic
  insert-where-count-below-cap statement, so parallel activations
  cannot exceed the cap. `www.` is stripped for site identity, so www
  and apex are one store. Validation auto-activates the supplied
  `site_url` on first use (that is the plugin's save/validate flow);
  `/api/site/register` additionally issues the evidence token and
  stores the optional `admin_email`. Every license failure keeps a
  distinct `reason` plus a human `message` (`activation_limit_reached`,
  `unknown_benefit`, `unknown_status`, `storage_not_configured`,
  `benefit_mapping_not_configured`, `revoked`, `expired`, …) through
  validate/register/scan-now/status, so the plugin never has to guess.
  Cancellation/revocation/refund webhooks and weekly Polar
  re-validation deactivate monitoring (`active = 0`); evidence pages
  remain readable, per Terms.
- Secrets are never logged or returned; `/health` returns no config.
