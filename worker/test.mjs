// Node tests for the AccessProof Worker. Run: node test.mjs
import assert from "node:assert/strict";
import {
  validateUrlForFetch, parseIPv4, isPrivateOrReservedIPv4,
  isPrivateOrReservedIPv6, analyzeHtml, verifyPolarSignature,
  badgeSvg, handleRequest,
} from "./src/index.js";

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log("ok - " + name);
}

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
await test("IP helpers", () => {
  assert.deepEqual(parseIPv4("192.168.0.1"), [192, 168, 0, 1]);
  assert.deepEqual(parseIPv4("0x7f000001"), [127, 0, 0, 1]);
  assert.equal(parseIPv4("999.1.1.1"), null);
  assert.equal(isPrivateOrReservedIPv4([8, 8, 8, 8]), false);
  assert.equal(isPrivateOrReservedIPv4([172, 32, 0, 1]), false);
  assert.equal(isPrivateOrReservedIPv6("2606:4700:4700::1111"), false);
  assert.equal(isPrivateOrReservedIPv6("2001:db8::1"), true);
});

/* ---------- HTML checks ---------- */
const GOOD = `<!doctype html><html lang="en-GB"><head>
<title>Example Store — Quality Widgets</title>
<meta name="description" content="Quality widgets shipped across Europe with care.">
<meta name="viewport" content="width=device-width, initial-scale=1"></head>
<body><h1>Widgets</h1><h2>Featured</h2>
<img src="/a.jpg" alt="Red widget on a white background">
<img src="/b.jpg" alt="">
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

await test("good page scores high, all checks pass/info", () => {
  const r = analyzeHtml(GOOD, "https://example.com/");
  assert.ok(r.score >= 90, "score " + r.score);
  assert.equal(r.findings.find((f) => f.id === "statement").status, "pass");
  assert.equal(r.findings.find((f) => f.id === "alt").status, "pass");
  assert.equal(r.findings.find((f) => f.id === "labels").status, "pass");
  assert.equal(r.coverage.images_sampled, 2);
  assert.ok(r.limitations.length >= 3);
});
await test("bad page scores low with specific failures", () => {
  const r = analyzeHtml(BAD, "https://example.com/");
  assert.ok(r.score < 40, "score " + r.score);
  assert.equal(r.findings.find((f) => f.id === "statement").status, "fail");
  assert.equal(r.findings.find((f) => f.id === "alt").status, "fail");
  assert.equal(r.findings.find((f) => f.id === "labels").status, "fail");
  assert.equal(r.findings.find((f) => f.id === "lang").status, "fail");
});
await test("no images/forms renormalises instead of punishing", () => {
  const r = analyzeHtml(`<html lang="de"><head><title>Ein ausreichend langer Titel</title>
    <meta name="description" content="Eine ausreichend lange Beschreibung fuer diese Seite hier.">
    <meta name="viewport" content="width=device-width"></head>
    <body><h1>Hallo</h1><a href="/barrierefreiheit">Barrierefreiheit</a></body></html>`);
  assert.equal(r.findings.find((f) => f.id === "alt").status, "info");
  assert.equal(r.findings.find((f) => f.id === "labels").status, "info");
  assert.ok(r.score >= 90, "score " + r.score);
});
await test("findings never make a legal determination", () => {
  const blob = JSON.stringify(analyzeHtml(BAD)) + JSON.stringify(analyzeHtml(GOOD));
  assert.ok(!/compliant|violates|certified/i.test(blob));
  assert.match(blob, /Not legal advice or a legal audit/);
});
await test("script/style content does not pollute checks", () => {
  const r = analyzeHtml(`<html lang="en"><head><title>Long enough title here</title></head>
    <body><h1>Hi</h1><script>var x="<img src=a>";</script>
    <style>.a{content:"<h3>"}</style></body></html>`);
  assert.equal(r.coverage.images_sampled, 0);
  assert.equal(r.coverage.headings_sampled, 1);
});

/* ---------- webhook HMAC ---------- */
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
await test("plain hex HMAC signature verifies", async () => {
  const secret = "plain-secret";
  const body = "{}";
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body)));
  const hex = [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
  const headers = new Headers({ "x-polar-signature": hex });
  assert.equal(await verifyPolarSignature({ secret, headers, rawBody: body }), true);
});

/* ---------- routes ---------- */
const req = (path, init) => new Request("https://accessproof.example" + path, init);

await test("GET / landing: grader, pricing, TODO_POLAR, CSP, JSON-LD", async () => {
  const res = await handleRequest(req("/"), {});
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /id="scan-form"/);
  assert.match(html, /\$<span[^>]*>29</);
  assert.match(html, /TODO_POLAR/);
  assert.match(html, /application\/ld\+json/);
  assert.match(html, /Not legal advice or a legal audit/);
  assert.match(html, /prefers-color-scheme:dark/);
  assert.ok(!/compliant|violates/i.test(html));
  const csp = res.headers.get("content-security-policy");
  assert.match(csp, /script-src 'nonce-/);
  assert.equal(res.headers.get("x-content-type-options"), "nosniff");
});
await test("GET /health, /llms.txt, /robots.txt, /sitemap.xml, badge", async () => {
  const health = await (await handleRequest(req("/health"), {})).json();
  assert.equal(health.ok, true);
  assert.equal(health.polar_configured, false);
  assert.match(await (await handleRequest(req("/llms.txt"), {})).text(), /AccessProof/);
  assert.match(await (await handleRequest(req("/robots.txt"), {})).text(), /Sitemap:/);
  assert.match(await (await handleRequest(req("/sitemap.xml"), {})).text(), /<urlset/);
  const badge = await (await handleRequest(req("/badge.svg?score=87&date=2026-12-12"), {})).text();
  assert.match(badge, /87\/100 · 2026-12-12/);
  assert.match(badgeSvg("9999", "junk"), /100\/100/);
  assert.ok(!badgeSvg("<script>", "").includes("<script>"));
});
await test("POST /api/scan rejects SSRF targets without fetching", async () => {
  for (const url of ["http://169.254.169.254/", "http://localhost/admin", "file:///etc/passwd"]) {
    const res = await handleRequest(req("/api/scan", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    }), {});
    assert.equal(res.status, 400, url);
  }
  const get = await handleRequest(req("/api/scan"), {});
  assert.equal(get.status, 405);
});
await test("license validate: not_configured, no leak", async () => {
  const res = await handleRequest(req("/api/license/validate", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ key: "AP-TEST-KEY" }),
  }), {});
  assert.deepEqual(await res.json(), { valid: false, reason: "not_configured" });
});
await test("webhook: unsigned 401, signed 200, replay duplicate", async () => {
  const secretB64 = btoa("webhook-test-secret-material-01234");
  const env = { POLAR_WEBHOOK_SECRET: "whsec_" + secretB64 };
  const body = JSON.stringify({ type: "order.created", data: { id: "ord_1", amount: 2900, currency: "usd", product: { name: "Store" } } });
  const unsigned = await handleRequest(req("/webhooks/polar", { method: "POST", body }), env);
  assert.equal(unsigned.status, 401);
  const ts = String(Math.floor(Date.now() / 1000));
  const sig = await signStandard(secretB64, "msg_test_1", ts, body);
  const init = { method: "POST", body, headers: { "webhook-id": "msg_test_1", "webhook-timestamp": ts, "webhook-signature": "v1," + sig } };
  const signed = await handleRequest(req("/webhooks/polar", init), env);
  assert.equal(signed.status, 200);
  const replay = await handleRequest(req("/webhooks/polar", init), env);
  assert.deepEqual(await replay.json(), { ok: true, duplicate: true });
  const unconfigured = await handleRequest(req("/webhooks/polar", { method: "POST", body }), {});
  assert.equal(unconfigured.status, 503);
});
await test("404 for unknown routes", async () => {
  assert.equal((await handleRequest(req("/nope"), {})).status, 404);
});

console.log("\n" + passed + " tests passed");
