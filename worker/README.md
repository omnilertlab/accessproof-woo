# AccessProof Worker

Single plain-JS Cloudflare Worker (no build step): landing page with
zero-login grader, scan API, Polar license validation, Polar webhook,
dated badge, `llms.txt` / `robots.txt` / `sitemap.xml`.

## Routes

| Route | Method | Notes |
|---|---|---|
| `/` | GET | Landing + grader (light/dark, nonce CSP, JSON-LD) |
| `/api/scan` | POST `{url}` | SSRF-guarded fetch, deterministic checks, Cache-API cached 1h, rate-limited 20/hr/IP |
| `/api/license/validate` | POST `{key}` | Polar license-key validation; `{valid:false,reason:"not_configured"}` until token set |
| `/webhooks/polar` | POST | HMAC-SHA256 verified (Standard Webhooks + plain HMAC), 401 unsigned, idempotent by event id, Telegram `[ACCESSPROOF]` sale alert |
| `/health` | GET | Status + which integrations are configured (booleans only) |
| `/badge.svg?score=87&date=2026-12-12` | GET | Dated baseline badge |
| `/llms.txt`, `/robots.txt`, `/sitemap.xml` | GET | AEO/SEO basics |

Claim rule everywhere: findings are detected / not detected with coverage
and limitations. Footer: "Continuous technical baseline monitoring. Not
legal advice or a legal audit."

## Before deploy (parent)

1. Replace the four `TODO_POLAR_*` placeholders in `src/index.js`
   (`POLAR_LINKS`) with live Polar checkout links. The landing shows a
   visible "Checkout link pending — TODO_POLAR" note until then.
2. Secrets (never in chat/files): `POLAR_ACCESS_TOKEN`,
   `POLAR_WEBHOOK_SECRET`, `TELEGRAM_BOT_TOKEN` via
   `wrangler secret put <NAME>` or the CF API.
3. Vars: `POLAR_ORGANIZATION_ID` (optional),
   `POLAR_BENEFIT_TIERS` JSON mapping benefit id → `store`/`agency`
   (see commented example in `wrangler.toml`).
4. Point the Polar webhook at `https://<host>/webhooks/polar` for
   `order.created` + `subscription.created`.
5. Custom domain `accessproof.omnilert.tech` (uncomment route in
   `wrangler.toml` once DNS is ready; workers.dev works meanwhile).

## Deploy

```sh
cd worker
npx wrangler deploy          # or CF API multipart upload of src/index.js
node test.mjs                # must pass before/after deploy
curl -s https://<host>/health
```

Multipart-upload note: single module `src/index.js`, `main_module`
metadata, no bindings required. Compatibility date in `wrangler.toml`.

## Guardrails honoured

- 0 new Cloudflare Cron Triggers, 0 KV writes (Cache API only), no D1/R2.
- SSRF: http/https only, default ports only, no URL credentials,
  private/reserved/loopback/link-local/metadata hosts blocked (incl.
  integer/hex IP forms and IPv4-mapped IPv6), redirects re-validated
  (cap 3), 8s timeout, 1.5 MB size cap, identifying User-Agent with
  `hi@omnilert.tech`. Known limit: Workers resolves DNS itself, so
  DNS-rebinding cannot be fully pinned in v1.
- Webhook idempotency is in-memory per isolate in v1.
  TODO(D1): persist event ids when paid pilots start.
- Secrets are never logged or returned; license validation returns only
  `valid`, `tier`, `status`, `expires_at`, `reason`.
