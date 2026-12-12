# DECISIONS — AccessProof for WooCommerce

Locked 2026-12-12 (Phase 0, blank seed brief, autonomous discovery).

## Decision
Build **AccessProof for WooCommerce**: a free WordPress.org plugin that audits a
WooCommerce catalog/checkout for EAA technical-baseline gaps (product/variation
image alt text, checkout labels/errors, heading order, icon-only controls,
accessibility-statement presence), generates an honest accessibility statement
from actual findings, and sells paid **monitoring + dated evidence packs**
(Store $29/mo, Agency $79/mo for 5 stores, annual = 10× monthly) powered by
the existing Camber scanner backend. A free zero-login web grader and, later,
an Apify lead-enricher Actor (weak-site scoring for agencies) are distribution
surfaces, not separate products.

## Why (evidence, 12 Dec 2026 research)
- Portfolio bottleneck is distribution: Apify 9 Actors, Edge APIs, MCP Ledger,
  Whop, Game Studio all live at $0. Developer utilities don't convert
  (<5% of MCP servers monetize; x402 organic ≈ $0.6–1.2M/mo globally).
- WordPress.org is the only marketplace with proven in-admin discovery at our
  scale: Equalize Accessibility Checker 10,000+ installs, WP Accessibility
  60,000+, WooCommerce EU VAT 30,000+ (compliance extensions get found).
- EAA has applied since 28 Jun 2025; first reported fines €800–€1,000
  (Czechia, missing accessibility statement); Carrefour FR court order with
  €500/day penalty. Enforcement/evidence phase, not countdown.
- Pricing proof: EAAKit €19/€49/€199 per month (WooCommerce-specific);
  Equalize Pro $190/yr 1 site, $2,250/yr 25 sites; accessiBe $59/mo;
  UserWay $49/mo; A11yScope Agency $149/mo.
- Synergy: Camber already owns WCAG scanning, statement verification,
  evidence storage, Polar checkout/webhook, claim rules. This is a new
  distribution surface + catalog-specific wedge, not a duplicate scanner.

## Rejected
- Another API/MCP/utility Actor (Track C verdict: repeats $0).
- Standalone agency evidence-pack SaaS (Track B winner = Camber's live ladder;
  duplicate silo).
- Framer Launch Proof (38/50; crowded SEO/a11y/consent, SplitCraft install
  base unverified) — pivot candidate if WP monetization fails.
- VS Code MCP Trust Gate (41/50 raw, distribution-capped; comparable
  StackGuard 173 installs) — second product later, not flagship.
- Shopify app ($19 registration + Shopify billing + 2–4wk review; breaks
  zero-spend), Chrome extension ($5 fee, median price $6.34/mo),
  Webflow SEO (59 apps + native AI).

## Adversarial stress-test (pre-mortem)
1. **"Installs but no pay"** — free plugin too complete / paid layer weak.
   Mitigation: paid = weekly re-scan drift alerts + dated evidence pack +
   agency white-label (external service, WP.org-compliant), $19/mo entry
   fallback if EAAKit traction demands. Gate: 100 installs + 3 paid pilots
   in 30 days post-approval, else pivot engine to Framer Launch Proof.
2. **WP.org review rejection (trialware)** — free plugin must be genuinely
   complete locally; paid features live in external service only; disclose
   external calls in readme.
3. **Legal-claim risk** — never "EAA compliant/certified". Copy: "technical
   baseline monitoring and evidence. Not legal advice or a legal audit."
   Statement generated from findings, lists unresolved manual-review items.
4. **Support burden** (themes/builders/checkout variants) — v1 scope is
   catalog data + statement + template checks via WP/Woo APIs only, no
   theme surgery, no overlay injection.
5. **Alt-text quality** — attribute-templated drafts, merchant approval
   required, duplicate detection; no vision-AI promise in v1 (BYOK later).

## Guardrails (standing, non-negotiable)
$0 spend; 0 new Cloudflare Cron Triggers (account 1/5); 0 KV writes on
public reads (Cache API); CPU p99 <10ms; public contact hi@omnilert.tech;
entity Mehraban Hamavandy (trading as OmniLertLab), London, UK; logins only
in Yuto's local Chrome; secrets via secure flows only, never chat/memory;
untrusted URLs never opened in logged-in Chrome; Postmark ceiling <70/mo
account-wide until 16 Dec SMTP2GO switch.
