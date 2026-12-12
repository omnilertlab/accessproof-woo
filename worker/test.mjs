// Node tests for the AccessProof Worker. Run: node test.mjs
import assert from "node:assert/strict";
import {
  validateUrlForFetch, parseIPv4, isPrivateOrReservedIPv4,
  isPrivateOrReservedIPv6, analyzeHtml, verifyPolarSignature,
  badgeSvg, signBadgeParams, handleRequest, MAX_HTML_BYTES,
} from "./src/index.js";

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log("ok - " + name);
}
let ipCounter = 0;
const req = (path, init = {}) => new Request("https://accessproof.example" + path, {
  ...init,
  headers: { "cf-connecting-ip": "203.0.113." + (++ipCounter), ...(init.headers || {}) },
});
const jsonPost = (path, body, headers = {}) => req(path, {
  method: "POST",
  headers: { "Content-Type": "application/json", ...headers },
  body: JSON.stringify(body),
});

/* ---------- SSRF guard ---------- */
await test("allows public https/http URLs", () => {
  assert.equal(validateUrlForFetch("https://example.com/shop").ok, true);
  assert.equal(validateUrlForFetch("http://shop.example.co.uk/").ok, true);
  assert.equal(validateUrlForFetch("https://8.8.8.8/").ok, true);
  assert.equal(validateUrlForFetch("https://[2606:4700:4700::1111]/").ok, true);
});
await test("blocks schemes, credentials, odd ports, bare names", () => {
  for (const u of ["file:///etc/passwd", "ftp://example.com/", "gopher://example.com/",
    "https://user:pass@example.com/", "https://example.com:8443/",
    "http://example.com:8080/", "https://intranet/", "not a url", "", 42, null]) {
    assert.equal(validateUrlForFetch(u).ok, false, String(u));
  }
});
await test("blocks private/reserved/metadata hosts incl. encoded forms", () => {
  for (const u of [
    "http://localhost/", "http://foo.localhost/", "http://printer.local/",
    "http://metadata.google.internal/computeMetadata/v1/",
    "http://169.254.169.254/latest/meta-data/", "http://127.0.0.1/",
    "http://127.1/", "http://2130706433/", "http://0x7f000001/",
    "http://10.0.0.5/", "http://172.16.0.1/", "http://172.31.255.255/",
    "http://192.168.1.1/", "http://100.64.0.1/", "http://0.0.0.0/",
    "http://224.0.0.1/", "http://255.255.255.255/", "http://192.0.2.1/",
    "http://[::1]/", "http://[::]/", "http://[fe80::1]/", "http://[fd00::1]/",
    "http://[::ffff:127.0.0.1]/", "http://[::ffff:7f00:1]/", "http://[ff02::1]/",
    "http://service.internal/", "http://host.home.arpa/",
  ]) {
    assert.equal(validateUrlForFetch(u).ok, false, u);
  }
});
await test("blocks NAT64/6to4/Teredo/SIIT embeddings of private IPv4", () => {
  for (const u of [
    "http://[64:ff9b::a9fe:a9fe]/",          // NAT64 -> 169.254.169.254
    "http://[64:ff9b:1::a9fe:a9fe]/",        // local-use NAT64
    "http://[64:ff9b::7f00:1]/",             // NAT64 -> 127.0.0.1
    "http://[2002:7f00:1::]/",               // 6to4 -> 127.0.0.1
    "http://[2002:a9fe:a9fe::]/",            // 6to4 -> metadata
    "http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/", // Teredo
    "http://[::ffff:0:127.0.0.1]/",          // SIIT
    "http://[::ffff:0:7f00:1]/",             // SIIT hex tail
    "http://[::127.0.0.1]/",                 // IPv4-compatible
  ]) {
    assert.equal(validateUrlForFetch(u).ok, false, u);
  }
});
await test("blocks nip.io-style DNS-to-private hostnames", () => {
  for (const u of [
    "http://127.0.0.1.nip.io/", "http://169.254.169.254.nip.io/latest/meta-data/",
    "http://10.0.0.5.sslip.io/", "http://127-0-0-1.example.com/",
    "http://192.168.1.1.example.com/", "http://app.10.1.2.3.example.co.uk/",
    "http://lvh.me/", "http://foo.localtest.me/",
  ]) {
    assert.equal(validateUrlForFetch(u).ok, false, u);
  }
  // Public embedded IPs in ordinary hostnames are not blocked by pattern.
  assert.equal(validateUrlForFetch("https://8-8-8-8.example.com/").ok, true);
});
await test("IP helpers", () => {
  assert.deepEqual(parseIPv4("192.168.0.1"), [192, 168, 0, 1]);
  assert.deepEqual(parseIPv4("0x7f000001"), [127, 0, 0, 1]);
  assert.equal(parseIPv4("999.1.1.1"), null);
  assert.equal(isPrivateOrReservedIPv4([8, 8, 8, 8]), false);
  assert.equal(isPrivateOrReservedIPv4([172, 32, 0, 1]), false);
  assert.equal(isPrivateOrReservedIPv6("2606:4700:4700::1111"), false);
  assert.equal(isPrivateOrReservedIPv6("2001:db8::1"), true);
  assert.equal(isPrivateOrReservedIPv6("64:ff9b::808:808"), true); // NAT64 even for public embed
});

/* ---------- HTML checks ---------- */
const GOOD = `<!doctype html><html lang="en-GB"><head>
<title>Example Store — Quality Widgets</title>
<meta name="description" content="Quality widgets shipped across Europe with care.">
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body><h1>Widgets</h1><h2>Featured</h2>
<img src="/a.jpg" alt="Red widget on a white background">
<img src="/b.jpg" alt="" role="presentation">
<form><label for="email">Email</label><input id="email" type="email">
<label>Search <input type="search" name="q"></label>
<input type="submit" value="Go"></form>
<a href="/accessibility-statement">Accessibility statement</a>
</body></html>`;

const BAD = `<html><head><title>Hi</title></head><body>
<h2>Welcome</h2><h4>Skipped</h4>
<img src="/x.jpg"><img src="/y.jpg" alt="IMG_2041.jpg"><img src="/z.jpg" alt="image">
<form><input type="text" placeholder="Your name"><input type="email"></form>
</body></html>`;

await test("good page scores 100 with full coverage, all checks pass", () => {
  const r = analyzeHtml(GOOD, "https://example.com/");
  assert.equal(r.score, 100, "score " + r.score);
  assert.equal(r.coverage.coverage_percent, 100);
  assert.equal(r.coverage.score_capped, false);
  for (const id of ["statement", "alt", "labels"]) {
    assert.equal(r.findings.find((f) => f.id === id).status, "pass", id);
  }
});
await test("bad page scores low with specific failures", () => {
  const r = analyzeHtml(BAD, "https://example.com/");
  assert.ok(r.score < 40, "score " + r.score);
  assert.equal(r.findings.find((f) => f.id === "statement").status, "fail");
  assert.equal(r.findings.find((f) => f.id === "alt").status, "fail");
  assert.equal(r.findings.find((f) => f.id === "labels").status, "fail");
  assert.equal(r.findings.find((f) => f.id === "lang").status, "fail");
});
await test("50 images with unmarked empty alt no longer score 100", () => {
  const imgs = Array.from({ length: 50 }, (_, i) => `<img src="/p${i}.jpg" alt="">`).join("");
  const r = analyzeHtml(`<html lang="en"><head><title>Example Store Widgets</title>
    <meta name="description" content="Quality widgets shipped across Europe with care.">
    <meta name="viewport" content="width=device-width"></head>
    <body><h1>Widgets</h1>${imgs}
    <form><label for="e">Email</label><input id="e" type="email"></form>
    <a href="/accessibility-statement">Accessibility statement</a></body></html>`);
  const alt = r.findings.find((f) => f.id === "alt");
  assert.equal(alt.status, "fail");
  assert.equal(alt.earned, 0);
  assert.ok(r.score <= 70, "score " + r.score);
});
await test("marked-decorative empty alt passes; aria-hidden counts too", () => {
  const r = analyzeHtml(`<html lang="en"><head><title>Example Store Widgets</title></head>
    <body><h1>W</h1><img src="/a.jpg" alt="" role="none"><img src="/b.jpg" alt="" aria-hidden="true">
    <img src="/c.jpg" alt="Blue widget front view"></body></html>`);
  assert.equal(r.findings.find((f) => f.id === "alt").status, "pass");
});
await test("duplicated alt is penalised; title-only and dangling aria-labelledby fail", () => {
  const imgs = Array.from({ length: 50 }, (_, i) => `<img src="/p${i}.jpg" alt="Red widget">`).join("");
  const r = analyzeHtml(`<html lang="en"><head><title>Example Store Widgets</title>
    <meta name="description" content="Quality widgets shipped across Europe with care.">
    <meta name="viewport" content="width=device-width"></head>
    <body><h1>Widgets</h1>${imgs}
    <form><input type="text" title="Your name"><input type="email" aria-labelledby="nonexistent"></form>
    <a href="/blog/accessibility">Accessibility</a></body></html>`, "https://example.com/");
  assert.equal(r.findings.find((f) => f.id === "alt").status, "fail");
  assert.match(r.findings.find((f) => f.id === "alt").detail, /duplicate/);
  const labels = r.findings.find((f) => f.id === "labels");
  assert.equal(labels.status, "fail");
  assert.equal(labels.earned, 0);
  assert.match(labels.detail, /title attribute only/);
  assert.match(labels.detail, /aria-labelledby pointing at missing/);
  assert.equal(r.findings.find((f) => f.id === "statement").status, "fail");
  assert.ok(r.score < 60, "score " + r.score);
});
await test("valid aria-labelledby passes; empty referenced element fails", () => {
  const ok = analyzeHtml(`<html lang="en"><head><title>Example Store Widgets</title></head>
    <body><h1>W</h1><span id="lbl">Email address</span>
    <form><input type="email" aria-labelledby="lbl"></form></body></html>`);
  assert.equal(ok.findings.find((f) => f.id === "labels").status, "pass");
  const empty = analyzeHtml(`<html lang="en"><head><title>Example Store Widgets</title></head>
    <body><h1>W</h1><span id="lbl"></span>
    <form><input type="email" aria-labelledby="lbl"></form></body></html>`);
  assert.equal(empty.findings.find((f) => f.id === "labels").status, "fail");
});
await test("statement detection: real statement links pass, mentions fail", () => {
  const page = (link) => analyzeHtml(
    `<html lang="en"><head><title>Example Store Widgets</title></head><body><h1>W</h1>${link}</body></html>`,
    "https://example.com/").findings.find((f) => f.id === "statement").status;
  assert.equal(page(`<a href="/accessibility-statement">Read more</a>`), "pass");
  assert.equal(page(`<a href="/pages/accessibility">Accessibility</a>`), "pass");
  assert.equal(page(`<a href="/legal">Accessibility statement</a>`), "pass");
  assert.equal(page(`<a href="/barrierefreiheit">Barrierefreiheit</a>`), "pass");
  assert.equal(page(`<a href="/blog/accessibility">Accessibility</a>`), "fail");
  assert.equal(page(`<a href="/blog/accessibility-tips">Accessibility tips</a>`), "fail");
  assert.equal(page(`<a href="/news/2026/accessibility">Accessibility</a>`), "fail");
  assert.equal(page(`<a href="/accessibility-widget">Accessibility widget</a>`), "fail");
  assert.equal(page(`<a href="#">Accessibility statement</a>`), "fail");
});
await test("renormalisation cannot mint 100 when alt/labels unsampled", () => {
  const r = analyzeHtml(`<html lang="de"><head><title>Ein ausreichend langer Titel</title>
    <meta name="description" content="Eine ausreichend lange Beschreibung fuer diese Seite hier.">
    <meta name="viewport" content="width=device-width"></head>
    <body><h1>Hallo</h1><a href="/barrierefreiheit">Barrierefreiheit</a></body></html>`);
  assert.equal(r.findings.find((f) => f.id === "alt").status, "info");
  assert.equal(r.findings.find((f) => f.id === "labels").status, "info");
  assert.equal(r.coverage.coverage_percent, 45);
  assert.equal(r.coverage.score_cap, 80);
  assert.equal(r.coverage.score_capped, true);
  assert.ok(r.score <= 80, "score " + r.score);
  assert.ok(r.limitations.some((l) => /capped/.test(l)));
});
await test("analyser is CPU-bounded on adversarial markup", () => {
  const cases = [
    "<a href=x>".repeat(60000),                       // unclosed anchors
    "<label>".repeat(30000) + "<input>".repeat(30000),
    "<a href=x><a href=y>".repeat(30000),             // nested anchors
    "<script>".repeat(20000),
    "<div id=x".repeat(40000),
    "x".repeat(2_000_000),
  ];
  for (const html of cases) {
    const t0 = Date.now();
    const r = analyzeHtml(html, "https://example.com/");
    const ms = Date.now() - t0;
    assert.ok(ms < 1000, "took " + ms + "ms for " + html.slice(0, 20));
    assert.ok(r.score >= 0 && r.score <= 100);
  }
  assert.equal(MAX_HTML_BYTES, 256 * 1024);
});
await test("findings never make a legal determination; entities cannot throw", () => {
  const blob = JSON.stringify(analyzeHtml(BAD)) + JSON.stringify(analyzeHtml(GOOD));
  assert.ok(!/compliant|violates|certified/i.test(blob));
  assert.match(blob, /Not legal advice or a legal audit/);
  const r = analyzeHtml(`<html lang="en"><head><title>&#x110000; &#999999999; long title here</title></head><body><h1>Hi</h1></body></html>`);
  assert.ok(r.score >= 0);
});
await test("script/style content and data-alt do not pollute checks", () => {
  const r = analyzeHtml(`<html lang="en"><head><title>Long enough title here</title></head>
    <body><h1>Hi</h1><script>var x="<img src=a>";</script>
    <style>.a{content:"<h3>"}</style>
    <img src="/a.jpg" data-alt="Not alt text"></body></html>`);
  assert.equal(r.coverage.images_sampled, 1);
  assert.equal(r.coverage.headings_sampled, 1);
  assert.match(r.findings.find((f) => f.id === "alt").detail, /1 with no alt attribute/);
});

/* ---------- webhook verification ---------- */
async function signStandard(secretB64, id, ts, body) {
  const key = await crypto.subtle.importKey("raw",
    Uint8Array.from(atob(secretB64), (c) => c.charCodeAt(0)),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(id + "." + ts + "." + body));
  return btoa(String.fromCharCode(...new Uint8Array(sig)));
}
await test("standard-webhooks signature verifies; tamper/stale fails", async () => {
  const secretB64 = btoa("test-secret-key-material-0123456789");
  const secret = "whsec_" + secretB64;
  const body = JSON.stringify({ type: "order.created", data: { id: "o1" } });
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = await signStandard(secretB64, "msg_1", ts, body);
  const headers = new Headers({ "webhook-id": "msg_1", "webhook-timestamp": ts, "webhook-signature": "v1," + sig });
  assert.equal(await verifyPolarSignature({ secret, headers, rawBody: body }), true);
  assert.equal(await verifyPolarSignature({ secret, headers, rawBody: body + " " }), false);
  const stale = new Headers({ "webhook-id": "msg_1", "webhook-timestamp": "1000000000", "webhook-signature": "v1," + sig });
  assert.equal(await verifyPolarSignature({ secret, headers: stale, rawBody: body }), false);
  assert.equal(await verifyPolarSignature({ secret, headers: new Headers(), rawBody: body }), false);
  assert.equal(await verifyPolarSignature({ secret: "", headers, rawBody: body }), false);
});
await test("plain HMAC fallback is gone; malformed whsec fails closed", async () => {
  const body = "{}";
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode("plain-secret"),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body)));
  const hex = [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
  assert.equal(await verifyPolarSignature({
    secret: "plain-secret", headers: new Headers({ "x-polar-signature": hex }), rawBody: body,
  }), false);
  // Even with fresh standard headers, a plain body-HMAC must not verify.
  const secretB64 = btoa("test-secret-key-material-0123456789");
  const ts = String(Math.floor(Date.now() / 1000));
  const plainKey = await crypto.subtle.importKey("raw",
    Uint8Array.from(atob(secretB64), (c) => c.charCodeAt(0)),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const plainSig = btoa(String.fromCharCode(...new Uint8Array(
    await crypto.subtle.sign("HMAC", plainKey, new TextEncoder().encode(body)))));
  assert.equal(await verifyPolarSignature({
    secret: "whsec_" + secretB64,
    headers: new Headers({ "webhook-id": "m", "webhook-timestamp": ts, "webhook-signature": "v1," + plainSig }),
    rawBody: body,
  }), false);
  assert.equal(await verifyPolarSignature({
    secret: "whsec_!!!not-base64!!!",
    headers: new Headers({ "webhook-id": "m", "webhook-timestamp": ts, "webhook-signature": "v1,abc" }),
    rawBody: body,
  }), false);
});

/* ---------- fakes: D1 + fetch ---------- */
function fakeDb() {
  const db = { licenses: new Map(), sites: [], scans: [], events: new Set(), nextSite: 1, nextScan: 1 };
  db.prepare = (sql) => ({
    bind(...args) {
      return {
        async run() {
          if (sql.includes("INSERT INTO licenses")) {
            db.licenses.set(args[0], { license_hash: args[0], tier: args[1] });
            return { meta: { changes: 1 } };
          }
          if (sql.includes("INSERT INTO sites")) {
            const row = { id: db.nextSite++, license_hash: args[0], site_url: args[1],
              site_host: args[2], evidence_token_hash: args[3], created_at: args[4],
              last_scan_at: null, active: 1 };
            db.sites.push(row);
            return { meta: { changes: 1, last_row_id: row.id } };
          }
          if (sql.includes("UPDATE sites SET evidence_token_hash")) {
            const row = db.sites.find((s) => s.id === args[2]);
            if (row) { row.evidence_token_hash = args[0]; row.site_url = args[1]; }
            return { meta: { changes: row ? 1 : 0 } };
          }
          if (sql.includes("INSERT INTO scans")) {
            db.scans.push({ id: db.nextScan++, site_id: args[0], scanned_at: args[1],
              score: args[2], coverage_percent: args[3], final_url: args[4],
              findings_json: args[5], limitations_json: args[6] });
            return { meta: { changes: 1 } };
          }
          if (sql.includes("UPDATE sites SET last_scan_at")) {
            const row = db.sites.find((s) => s.id === args[1]);
            if (row) row.last_scan_at = args[0];
            return { meta: { changes: 1 } };
          }
          if (sql.includes("INSERT OR IGNORE INTO webhook_events")) {
            if (db.events.has(args[0])) return { meta: { changes: 0 } };
            db.events.add(args[0]);
            return { meta: { changes: 1 } };
          }
          throw new Error("fakeDb run: " + sql);
        },
        async first() {
          if (sql.includes("COUNT(*)")) {
            return { n: db.sites.filter((s) => s.license_hash === args[0] && s.active === 1).length };
          }
          if (sql.includes("FROM sites WHERE license_hash")) {
            return db.sites.find((s) => s.license_hash === args[0] && s.site_host === args[1]) || null;
          }
          if (sql.includes("evidence_token_hash = ?")) {
            const site = db.sites.find((s) => s.evidence_token_hash === args[0]);
            if (!site) return null;
            return { ...site, tier: db.licenses.get(site.license_hash)?.tier };
          }
          if (sql.includes("FROM scans")) {
            const rows = db.scans.filter((s) => s.site_id === args[0])
              .sort((a, b) => b.scanned_at.localeCompare(a.scanned_at));
            return rows[0] || null;
          }
          throw new Error("fakeDb first: " + sql);
        },
        async all() {
          if (sql.includes("FROM scans")) {
            return { results: db.scans.filter((s) => s.site_id === args[0])
              .sort((a, b) => b.scanned_at.localeCompare(a.scanned_at)).slice(0, 52) };
          }
          if (sql.includes("FROM sites WHERE active")) {
            return { results: db.sites.filter((s) => s.active === 1).slice(0, args[0]) };
          }
          throw new Error("fakeDb all: " + sql);
        },
      };
    },
  });
  return db;
}

let polarResponse = { status: "granted", benefit_id: "ben_store", expires_at: null };
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  if (u.includes("api.polar.sh")) {
    return new Response(JSON.stringify(polarResponse), {
      status: polarResponse.__httpStatus || 200,
      headers: { "Content-Type": "application/json" },
    });
  }
  if (u.includes("api.telegram.org")) return new Response("{}", { status: 200 });
  // Any scanned site serves the GOOD fixture.
  return new Response(GOOD, { status: 200, headers: { "Content-Type": "text/html" } });
};

const polarEnv = (db) => ({
  POLAR_ACCESS_TOKEN: "test-token",
  POLAR_ORGANIZATION_ID: "org_test",
  POLAR_BENEFIT_TIERS: JSON.stringify({ ben_store: "store", ben_agency: "agency" }),
  BADGE_SECRET: "test-badge-secret",
  ...(db ? { DB: db } : {}),
});

/* ---------- routes: landing / legal / health ---------- */
await test("GET / landing: pilot mailto only, no buy links, trust fixes", async () => {
  const res = await handleRequest(req("/"), {});
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /id="scan-form"/);
  assert.match(html, /mailto:hi@omnilert\.tech\?subject=AccessProof%20Store%20founding%20pilot/);
  assert.ok(!html.includes("buy.polar.sh"), "checkout links must stay pulled");
  assert.ok(!html.includes("TODO_POLAR"));
  assert.ok(!/fines for missing|daily penalties/i.test(html), "unsourced fines claim removed");
  assert.ok(!/Affiliates earn/i.test(html), "affiliate claim removed");
  assert.ok(!/Cancel anytime/i.test(html), "cancel claim removed");
  assert.match(html, /github\.com\/omnilertlab\/accessproof-woo/);
  assert.match(html, /\/evidence\/sample/);
  assert.match(html, /<th scope="col">/);
  assert.match(html, /role="progressbar"/);
  assert.match(html, /aria-valuenow/);
  assert.match(html, /replace\(\/'\/g,"&#39;"\)/); // esc() escapes single quotes
  assert.ok(!html.includes("run(preset)"), "?url= must not auto-scan");
  assert.match(html, /--btn:#2563EB/); // dark-mode button bg passes AA with white text
  assert.match(html, /\/terms/); assert.match(html, /\/privacy/); assert.match(html, /\/refunds/);
  assert.match(html, /application\/ld\+json/);
  assert.match(html, /Not legal advice or a legal audit/);
  assert.ok(!/compliant|violates/i.test(html));
  assert.match(res.headers.get("content-security-policy"), /script-src 'nonce-/);
  assert.equal(res.headers.get("cache-control"), "no-store"); // nonce never shared-cached
});
await test("GET /health leaks no config; legal pages live; meta routes", async () => {
  const health = await (await handleRequest(req("/health"), polarEnv())).json();
  assert.deepEqual(Object.keys(health).sort(), ["ok", "version"]);
  for (const [path, needle] of [["/terms", /merchant of record/i],
      ["/privacy", /Data controller/i], ["/refunds", /14 days/i]]) {
    const res = await handleRequest(req(path), {});
    assert.equal(res.status, 200, path);
    const html = await res.text();
    assert.match(html, needle);
    assert.match(html, /Mehraban Hamavandy \(trading as OmniLertLab\)/);
    assert.match(html, /hi@omnilert\.tech/);
  }
  assert.match(await (await handleRequest(req("/llms.txt"), {})).text(), /AccessProof/);
  assert.match(await (await handleRequest(req("/robots.txt"), {})).text(), /Disallow: \/evidence\//);
  const sitemap = await (await handleRequest(req("/sitemap.xml"), {})).text();
  assert.match(sitemap, /\/terms/); assert.match(sitemap, /\/evidence\/sample/);
  const favicon = await (await handleRequest(req("/favicon.ico"), {})).text();
  assert.ok(!favicon.includes("/100"), "favicon is not a 100 badge");
});

/* ---------- badge signing ---------- */
await test("badge: unsigned/tampered forged 100 fails, signed passes, no secret 503", async () => {
  const env = polarEnv();
  const forged = await handleRequest(
    req("/badge.svg?score=100&date=2026-12-12&host=example.com&cov=100"), env);
  assert.equal(forged.status, 403);
  const sig = await signBadgeParams(env, { score: 84, date: "2026-12-12", host: "example.com", cov: 75 });
  const ok = await handleRequest(
    req(`/badge.svg?score=84&date=2026-12-12&host=example.com&cov=75&sig=${sig}`), env);
  assert.equal(ok.status, 200);
  assert.match(await ok.text(), /84\/100 · 2026-12-12 · example\.com · cov 75%/);
  const tampered = await handleRequest(
    req(`/badge.svg?score=100&date=2026-12-12&host=example.com&cov=75&sig=${sig}`), env);
  assert.equal(tampered.status, 403);
  const noSecret = await handleRequest(
    req(`/badge.svg?score=84&date=2026-12-12&host=example.com&cov=75&sig=${sig}`), {});
  assert.equal(noSecret.status, 503);
  const badDate = await handleRequest(
    req(`/badge.svg?score=84&date=9999-99-99&host=example.com&cov=75&sig=${sig}`), env);
  assert.equal(badDate.status, 400);
  assert.ok(!badgeSvg("<script>", "").includes("<script>"));
});

/* ---------- scan endpoint ---------- */
await test("POST /api/scan enforces content-type + same-origin, rejects SSRF", async () => {
  const env = polarEnv();
  const noOrigin = await handleRequest(jsonPost("/api/scan", { url: "https://example.com/" }), env);
  assert.equal(noOrigin.status, 403);
  const crossOrigin = await handleRequest(jsonPost("/api/scan",
    { url: "https://example.com/" }, { Origin: "https://evil.example" }), env);
  assert.equal(crossOrigin.status, 403);
  const textPlain = await handleRequest(req("/api/scan", {
    method: "POST", headers: { "Content-Type": "text/plain", Origin: "https://accessproof.example" },
    body: JSON.stringify({ url: "https://example.com/" }),
  }), env);
  assert.equal(textPlain.status, 415);
  for (const url of ["http://169.254.169.254/", "http://127.0.0.1.nip.io/", "http://[64:ff9b::a9fe:a9fe]/"]) {
    const res = await handleRequest(jsonPost("/api/scan", { url },
      { Origin: "https://accessproof.example" }), env);
    assert.equal(res.status, 400, url);
  }
  assert.equal((await handleRequest(req("/api/scan"), env)).status, 405);
});
await test("POST /api/scan success returns signed badge URL that verifies", async () => {
  const env = polarEnv();
  const res = await handleRequest(jsonPost("/api/scan", { url: "https://shop.example/" },
    { Origin: "https://accessproof.example" }), env);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.score, 100);
  assert.match(data.badge_url, /^\/badge\.svg\?.*sig=/);
  const badge = await handleRequest(req(data.badge_url), env);
  assert.equal(badge.status, 200);
  // Without BADGE_SECRET the grader must not hand out an unsigned badge.
  const noSecret = await handleRequest(jsonPost("/api/scan", { url: "https://shop.example/" },
    { Origin: "https://accessproof.example" }), {});
  assert.equal((await noSecret.json()).badge_url, null);
});
await test("scan rate limit: 11th scan from one IP in an hour is 429", async () => {
  const env = polarEnv();
  const headers = { Origin: "https://accessproof.example", "cf-connecting-ip": "198.51.100.99" };
  let last;
  for (let i = 0; i < 11; i++) {
    last = await handleRequest(req("/api/scan", {
      method: "POST", headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify({ url: "https://shop" + i + ".example/" }),
    }), env);
  }
  assert.equal(last.status, 429);
});

/* ---------- license + fulfillment ---------- */
await test("license: not_configured, unknown benefit and empty status are invalid", async () => {
  const unconfigured = await handleRequest(jsonPost("/api/license/validate",
    { license_key: "K", site_url: "https://shop.example/" }), {});
  assert.deepEqual(await unconfigured.json(), { valid: false, reason: "not_configured", tier: null });

  polarResponse = { status: "granted", benefit_id: "ben_unknown", expires_at: null };
  const unknown = await (await handleRequest(jsonPost("/api/license/validate",
    { license_key: "K2", site_url: "https://shop.example/" }), polarEnv(fakeDb()))).json();
  assert.equal(unknown.valid, false);
  assert.equal(unknown.reason, "unknown_benefit");

  polarResponse = { status: "", valid: true, benefit_id: "ben_store", expires_at: null };
  const empty = await (await handleRequest(jsonPost("/api/license/validate",
    { license_key: "K3", site_url: "https://shop.example/" }), polarEnv(fakeDb()))).json();
  assert.equal(empty.valid, false);
  assert.equal(empty.reason, "unknown_status");
});
await test("license: no D1 -> storage_not_configured, never valid", async () => {
  polarResponse = { status: "granted", benefit_id: "ben_store", expires_at: null };
  const res = await (await handleRequest(jsonPost("/api/license/validate",
    { license_key: "K4", site_url: "https://shop.example/" }), polarEnv())).json();
  assert.equal(res.valid, false);
  assert.equal(res.reason, "storage_not_configured");
  const noSite = await (await handleRequest(jsonPost("/api/license/validate",
    { license_key: "K4" }), polarEnv(fakeDb()))).json();
  assert.equal(noSite.valid, false);
  assert.equal(noSite.reason, "site_url_required");
});
await test("license binds to site with Store cap of 1, Agency cap of 5", async () => {
  const db = fakeDb();
  polarResponse = { status: "active", benefit_id: "ben_store", expires_at: null };
  const first = await (await handleRequest(jsonPost("/api/license/validate",
    { license_key: "STORE-KEY", site_url: "https://one.example/" }), polarEnv(db))).json();
  assert.equal(first.valid, true);
  assert.equal(first.tier, "store");
  const again = await (await handleRequest(jsonPost("/api/license/validate",
    { license_key: "STORE-KEY", site_url: "https://one.example/" }), polarEnv(db))).json();
  assert.equal(again.valid, true);
  const second = await (await handleRequest(jsonPost("/api/license/validate",
    { license_key: "STORE-KEY", site_url: "https://two.example/" }), polarEnv(db))).json();
  assert.equal(second.valid, false);
  assert.equal(second.reason, "activation_limit_reached");

  polarResponse = { status: "granted", benefit_id: "ben_agency", expires_at: null };
  for (let i = 1; i <= 5; i++) {
    const r = await (await handleRequest(jsonPost("/api/license/validate",
      { license_key: "AGENCY-KEY", site_url: "https://client" + i + ".example/" }), polarEnv(db))).json();
    assert.equal(r.valid, true, "agency site " + i);
  }
  const sixth = await (await handleRequest(jsonPost("/api/license/validate",
    { license_key: "AGENCY-KEY", site_url: "https://client6.example/" }), polarEnv(db))).json();
  assert.equal(sixth.valid, false);
  assert.equal(sixth.reason, "activation_limit_reached");
});
await test("fulfillment: register -> scan-now -> dated evidence page", async () => {
  const db = fakeDb();
  const env = polarEnv(db);
  polarResponse = { status: "granted", benefit_id: "ben_store", expires_at: null };
  const reg = await handleRequest(jsonPost("/api/site/register",
    { license_key: "PILOT-KEY", site_url: "https://shop.example/" }), env);
  assert.equal(reg.status, 200);
  const regBody = await reg.json();
  assert.equal(regBody.ok, true);
  assert.match(regBody.evidence_url, /\/evidence\/[A-Za-z0-9_-]{32,}$/);

  const scan = await handleRequest(jsonPost("/api/site/scan-now",
    { license_key: "PILOT-KEY", site_url: "https://shop.example/" }), env);
  assert.equal(scan.status, 200);
  const scanBody = await scan.json();
  assert.equal(scanBody.score, 100);
  assert.equal(scanBody.stored, true);
  assert.equal(db.scans.length, 1);

  const token = regBody.evidence_url.split("/evidence/")[1];
  const evidence = await handleRequest(req("/evidence/" + token), env);
  assert.equal(evidence.status, 200);
  const html = await evidence.text();
  assert.match(html, /Dated evidence pack/);
  assert.match(html, /100<small>\/100<\/small>/);
  assert.match(html, /Coverage: 100%/);
  assert.match(html, /Scan history/);
  assert.match(html, /Not legal advice or a legal audit/);
  assert.equal(evidence.headers.get("referrer-policy"), "no-referrer");

  const wrong = await handleRequest(req("/evidence/" + "A".repeat(43)), env);
  assert.equal(wrong.status, 404);
  const noDb = await handleRequest(jsonPost("/api/site/register",
    { license_key: "PILOT-KEY", site_url: "https://shop.example/" }), polarEnv());
  assert.equal(noDb.status, 403);
  assert.equal((await noDb.json()).error, "storage_not_configured");
});
await test("sample evidence pack is labelled and dated", async () => {
  const res = await handleRequest(req("/evidence/sample"), {});
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /Sample evidence pack/);
  assert.match(html, /woocommerce\.com/);
  assert.match(html, /Coverage:/);
  assert.match(html, /Not legal advice or a legal audit/);
});
await test("internal rescan requires bearer secret and scans registered sites", async () => {
  const db = fakeDb();
  const env = { ...polarEnv(db), INTERNAL_RESCAN_SECRET: "internal-test-secret" };
  polarResponse = { status: "granted", benefit_id: "ben_store", expires_at: null };
  await handleRequest(jsonPost("/api/site/register",
    { license_key: "LOOP-KEY", site_url: "https://shop.example/" }), env);
  const unauth = await handleRequest(jsonPost("/api/internal/rescan-all", {}), env);
  assert.equal(unauth.status, 401);
  const ok = await handleRequest(jsonPost("/api/internal/rescan-all", {},
    { Authorization: "Bearer internal-test-secret" }), env);
  assert.equal(ok.status, 200);
  const body = await ok.json();
  assert.equal(body.scanned, 1);
  assert.equal(db.scans.length, 1);
});

/* ---------- webhook route ---------- */
await test("webhook: unsigned 401, signed 200, replay duplicate, malformed secret 401", async () => {
  const secretB64 = btoa("webhook-test-secret-material-01234");
  const env = { POLAR_WEBHOOK_SECRET: "whsec_" + secretB64, DB: fakeDb() };
  const body = JSON.stringify({ type: "order.created", data: { id: "ord_1", amount: 2900, currency: "usd", product: { name: "Store" } } });
  const unsigned = await handleRequest(req("/webhooks/polar", { method: "POST", body }), env);
  assert.equal(unsigned.status, 401);
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = await signStandard(secretB64, "msg_test_1", ts, body);
  const init = { method: "POST", body, headers: { "webhook-id": "msg_test_1", "webhook-timestamp": ts, "webhook-signature": "v1," + sig } };
  assert.equal((await handleRequest(req("/webhooks/polar", init), env)).status, 200);
  const replay = await handleRequest(req("/webhooks/polar", init), env);
  assert.deepEqual(await replay.json(), { ok: true, duplicate: true });
  const malformed = await handleRequest(req("/webhooks/polar", init),
    { POLAR_WEBHOOK_SECRET: "whsec_!!!bad!!!" });
  assert.equal(malformed.status, 401);
  const unconfigured = await handleRequest(req("/webhooks/polar", { method: "POST", body }), {});
  assert.equal(unconfigured.status, 503);
});
await test("404 for unknown routes", async () => {
  assert.equal((await handleRequest(req("/nope"), {})).status, 404);
});

globalThis.fetch = realFetch;
console.log("\n" + passed + " tests passed");
