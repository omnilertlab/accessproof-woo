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
| `/` | GET | Landing + grader (light/dark, nonce CSP, JSON-LD, no shared cache) |
| `/terms` `/privacy` `/refunds` | GET | Entity, Polar as merchant of record, 14-day refund, claim limits |
| `/api/scan` | POST `{url}` | Same-origin + `application/json` only; SSRF-guarded fetch; 256 KB analysed cap (truncation disclosed); success cached 15 min, failures 60 s; rate-limited (below); returns signed `badge_url` or `null` |
| `/api/license/validate` | POST `{license_key, site_url}` | Polar validation + site activation (Store 1 site, Agency 5). Unknown benefit / empty status / no D1 ⇒ `valid:false` with a distinct `reason` |
| `/api/site/register` | POST `{license_key, site_url}` | Registers store for monitoring, returns `evidence_url` (token shown once; re-registering rotates it) |
| `/api/site/scan-now` | POST `{license_key, site_url}` | License-authenticated on-demand scan; result stored; drift vs previous scan reported |
| `/api/internal/rescan-all` | POST, `Authorization: Bearer <INTERNAL_RESCAN_SECRET>` | Weekly re-scan of registered sites (oldest first, `{"limit":20}` max 50). VM loop calls this — see below |
| `/evidence/:token` | GET | Dated evidence pack: latest findings, coverage, scan history, limitations, manual-review items. `noindex`, `no-referrer`, token stored hashed |
| `/evidence/sample` | GET | Labelled sample generated from a real scan of woocommerce.com (2026-12-12) |
| `/webhooks/polar` | POST | Standard Webhooks only (id + timestamp window + `v1,` HMAC); plain-HMAC fallback removed; idempotent via D1 `webhook_events` → Cache API → in-isolate set; Telegram `[ACCESSPROOF] 💸 SALE` alert |
| `/badge.svg?score&date&host&cov&sig` | GET | **Signed only.** HMAC-SHA256 over score+date+host+coverage with `BADGE_SECRET`. No secret ⇒ 503; bad/missing signature ⇒ 403. Forged `score=100` fails |
| `/health` | GET | `{ok, version}` only — no configuration state |
| `/llms.txt`, `/robots.txt`, `/sitemap.xml`, `/favicon.ico` | GET | AEO/SEO basics; favicon is the shield mark, not a score badge |

## Parent deploy checklist (not done by the worker author)

1. **D1**: create + bind as `DB`, apply `schema.sql`:
   ```sh
   wrangler d1 create accessproof
   wrangler d1 execute accessproof --remote --file=schema.sql
   ```
   Until `DB` is bound, license validation/registration/scan-now fail
   closed with `storage_not_configured` (never `valid:true`).
2. **Secrets** (`wrangler secret put`, never in chat/files):
   `POLAR_ACCESS_TOKEN`, `POLAR_WEBHOOK_SECRET` (must be `whsec_…`),
   `BADGE_SECRET` (long random; badge route is 503 until set),
   `INTERNAL_RESCAN_SECRET` (long random; weekly loop bearer),
   `TELEGRAM_BOT_TOKEN` (sale + drift alerts).
3. **Vars**: `POLAR_ORGANIZATION_ID` (required — validation fails closed
   without it) and `POLAR_BENEFIT_TIERS` JSON mapping benefit id →
   `store`/`agency` (required; unknown benefit ⇒ invalid).
4. Point the Polar webhook at `https://<host>/webhooks/polar` for
   `order.created` + `subscription.created`.
5. Custom domain `accessproof.omnilert.tech` (route in `wrangler.toml`).
6. Create/push the GitHub repo the landing links to
   (`github.com/omnilertlab/accessproof-woo`) or update the link.
7. `node test.mjs` must pass before/after deploy (33 tests).

`deploy.py` uploads via the CF API with `keep_bindings` for
`secret_text` + `d1`, so redeploying does not wipe secrets or the D1
binding. If `STATE.json` gains `d1_database_id`, it also sends the D1
binding explicitly.

## Weekly re-scan (VM loop, 0 Cron Triggers)

Customer license keys are stored only as hashes, so the loop cannot (and
must not) replay them against `/api/site/scan-now`. Instead the VM loop
calls the internal endpoint weekly with the bearer secret; the Worker
re-scans registered sites oldest-first, stores each scan, and fires a
Telegram drift alert when a score drops ≥10 points or a previously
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
  duplicated alt earns credit once; `title` alone is not a label;
  `aria-labelledby` must resolve to existing non-empty elements;
  statement detection requires a statement-like path or label
  (`/blog/accessibility` does not count). Renormalised scores are
  capped (−10 per unsampled alt/labels check) and coverage % is shown
  next to every score, in the API, on the badge, and in evidence packs.
- **CPU bounds**: analysed HTML hard-capped at 256 KB (larger pages
  truncated + disclosed); linear-time tag scanner with bounded
  inner-content windows and per-check sample caps. Gauntlet adversarial
  cases went from 2.7–10.1 s to ≤60 ms locally. One 8 s deadline covers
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
- **Rate limits** (fixed-window, hashed identities): scan 10/hr per IP +
  15/hr per target host (cache hits exempt from the host cap), license
  20/hr per IP and per key hash, register 20/hr per IP, scan-now 20/hr
  per IP + 30/day per key, evidence 60/hr per IP. **Limit**: Cache API
  counters are per-datacentre and read-modify-write racy (an in-isolate
  counter backs them up), so IP/colo rotation can exceed nominal caps.
  This is abuse damping, not a hard quota.
- **License binding**: activation is stored in D1 keyed by SHA-256 of
  the key; caps enforced per tier (Store 1, Agency 5). Validation
  auto-activates the supplied `site_url` on first use (that is the
  plugin's save/validate flow); `/api/site/register` additionally issues
  the evidence token.
- Secrets are never logged or returned; `/health` returns no config.
