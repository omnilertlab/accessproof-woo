// AccessProof for WooCommerce — single Cloudflare Worker.
// Landing + zero-login grader + scan API + Polar license/webhook wiring.
// Plain JS module, no build step. 0 KV writes, 0 Cron Triggers.
// Claim rule: findings are "detected / not detected" with coverage +
// limitations. This service never certifies a site and never makes a
// legal determination.

export const VERSION = "1.0.0";
const SERVICE = "accessproof";
const CONTACT = "hi@omnilert.tech";
const TELEGRAM_CHAT_ID = "-1005765585746";
const UA = "AccessProof-Grader/1.0 (+https://accessproof.omnilert.tech; " + CONTACT + ")";

// Parent: replace these four placeholders with live Polar checkout links.
export const POLAR_LINKS = {
  storeMonthly: "https://buy.polar.sh/polar_cl_ZsuosaAutk1EmQilbGQqrcSaj5TR9HIm5g6r51QziX6",
  storeAnnual: "https://buy.polar.sh/polar_cl_9z5a1vk5x9ZSc4GOuIzbJJJ09TAxR7YLnxlwj1fMoiG",
  agencyMonthly: "https://buy.polar.sh/polar_cl_oO9jRY9kazvLSCDEHscREjgUU0Kv7gPkWVL630MnlDA",
  agencyAnnual: "https://buy.polar.sh/polar_cl_1i3g5lOIAhR6HeYivKj5Ww24hQJSDopv62AL7428fCs",
};

const MAX_HTML_BYTES = 1_500_000;
const FETCH_TIMEOUT_MS = 8_000;
const MAX_REDIRECTS = 3;
const SCAN_CACHE_TTL_S = 3600;
const SCAN_RATE_LIMIT = 20; // per IP per hour
const LICENSE_RATE_LIMIT = 60; // per IP per hour

/* ---------------- small helpers ---------------- */

const enc = new TextEncoder();

export function escapeHtml(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;").replaceAll("'", "&#39;");
}

function timingSafeEqual(a, b) {
  const x = enc.encode(String(a)), y = enc.encode(String(b));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}

async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function b64ToBytes(b64) {
  const bin = atob(b64.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function bytesToB64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/* ---------------- SSRF guard ---------------- */

export function parseIPv4(host) {
  // Handles dotted decimal plus integer / hex / octal single-number forms
  // that some URL parsers accept (e.g. 2130706433, 0x7f000001, 017700000001).
  let h = host.trim().toLowerCase();
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/.test(h)) {
    const n = Number(h.startsWith("0x") ? parseInt(h, 16) : (/^0\d+$/.test(h) ? parseInt(h, 8) : parseInt(h, 10)));
    if (!Number.isSafeInteger(n) || n < 0 || n > 0xffffffff) return null;
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
  }
  const parts = h.split(".");
  if (parts.length !== 4) return null;
  const out = [];
  for (const p of parts) {
    if (!/^(0x[0-9a-f]+|\d+)$/.test(p)) return null;
    const n = p.startsWith("0x") ? parseInt(p, 16)
      : (p.length > 1 && p.startsWith("0") ? parseInt(p, 8) : parseInt(p, 10));
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    out.push(n);
  }
  return out;
}

export function isPrivateOrReservedIPv4(o) {
  const [a, b, c] = o;
  if (a === 0 || a === 10 || a === 127) return true;               // this-net, private, loopback
  if (a === 100 && b >= 64 && b <= 127) return true;               // CGNAT 100.64/10
  if (a === 169 && b === 254) return true;                         // link-local incl. cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;                // private
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;   // 192.0.0/24, TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true;              // 6to4 relay (deprecated)
  if (a === 192 && b === 168) return true;                         // private
  if (a === 198 && (b === 18 || b === 19)) return true;            // benchmarking 198.18/15
  if (a === 198 && b === 51 && c === 100) return true;             // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true;              // TEST-NET-3
  if (a >= 224) return true;                                       // multicast + reserved + broadcast
  return false;
}

export function isPrivateOrReservedIPv6(host) {
  let h = host.trim().toLowerCase().replace(/^\[|\]$/g, "").split("%")[0];
  // IPv4-mapped / compatible tail, e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1
  const tail = h.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (tail) {
    const v4 = parseIPv4(tail[1]);
    if (v4 && isPrivateOrReservedIPv4(v4)) return true;
    h = h.slice(0, -tail[1].length) + "0:0";
  }
  const halves = h.split("::");
  if (halves.length > 2) return true; // malformed -> block
  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    if (left.length + right.length > 8) return true;
    groups = [...left, ...Array(8 - left.length - right.length).fill("0"), ...right];
  } else {
    groups = h.split(":");
    if (groups.length !== 8) return true;
  }
  const g = groups.map((x) => parseInt(x || "0", 16));
  if (g.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return true;
  if (g.every((n) => n === 0)) return true;                        // :: unspecified
  if (g.slice(0, 7).every((n) => n === 0) && g[7] === 1) return true; // ::1 loopback
  if (g[0] >= 0xfe80 && g[0] <= 0xfebf) return true;               // fe80::/10 link-local
  if ((g[0] & 0xfe00) === 0xfc00) return true;                     // fc00::/7 unique-local
  if ((g[0] & 0xff00) === 0xff00) return true;                     // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;             // documentation
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // 100::/64 discard
  if (g.slice(0, 5).every((n) => n === 0) && g[5] === 0xffff) {   // ::ffff:a.b.c.d mapped
    return isPrivateOrReservedIPv4([g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255]);
  }
  return false;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost", "metadata.google.internal", "metadata", "instance-data",
  "instance-data-compute", "metadata.azure.internal",
]);

/**
 * Validate a user-supplied URL for server-side fetching.
 * Returns { ok:true, url } or { ok:false, error }.
 * Note: Workers fetch resolves DNS itself, so DNS-rebinding to a private
 * address cannot be fully pinned here; hostname/IP-literal checks +
 * redirect re-validation + Cloudflare egress rules are the v1 defence.
 */
export function validateUrlForFetch(raw) {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) {
    return { ok: false, error: "invalid_url" };
  }
  let u;
  try { u = new URL(raw.trim()); } catch { return { ok: false, error: "invalid_url" }; }
  if (u.protocol !== "https:" && u.protocol !== "http:") return { ok: false, error: "scheme_not_allowed" };
  if (u.username || u.password) return { ok: false, error: "credentials_not_allowed" };
  const defaultPort = u.protocol === "https:" ? "443" : "80";
  if (u.port && u.port !== defaultPort) return { ok: false, error: "port_not_allowed" };
  let host = u.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return { ok: false, error: "invalid_url" };
  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith(".localhost") ||
      host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa")) {
    return { ok: false, error: "host_not_allowed" };
  }
  if (host.includes(":")) { // IPv6 literal (URL keeps brackets off hostname)
    if (isPrivateOrReservedIPv6(host)) return { ok: false, error: "host_not_allowed" };
  } else {
    const v4 = parseIPv4(host);
    if (v4) {
      if (isPrivateOrReservedIPv4(v4)) return { ok: false, error: "host_not_allowed" };
    } else if (/^[\d.]+$/.test(host) || /^0x[0-9a-f.]+$/.test(host)) {
      return { ok: false, error: "invalid_url" }; // numeric-looking but unparseable
    } else if (!host.includes(".")) {
      return { ok: false, error: "host_not_allowed" }; // bare intranet name
    }
  }
  u.hash = "";
  return { ok: true, url: u };
}

/* ---------------- deterministic HTML checks ---------------- */

function stripNoise(html) {
  return html
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, " ")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, " ")
    .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript\s*>/gi, " ");
}
function attr(tag, name) {
  const m = tag.match(new RegExp("\\b" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))", "i"));
  return m ? (m[1] ?? m[2] ?? m[3] ?? "") : null;
}
function decodeEntities(s) {
  return String(s)
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&nbsp;/g, " ");
}
function textOf(fragment) {
  return decodeEntities(fragment.replace(/<[^>]*>/g, " ")).replace(/\s+/g, " ").trim();
}

const STATEMENT_RE = /accessibility[\s\-_]*(statement|declaration|policy)?|barrierefreiheit|accessibilit[àa]|declaraci[óo]n de accesibilidad|verklaring|tillg[äa]nglighet/i;
const FILENAME_ALT_RE = /^[\w\- ]+\.(jpe?g|png|gif|webp|avif|svg)$/i;
const GENERIC_ALT_RE = /^(image|img|photo|picture|product|thumbnail|banner|icon|logo|untitled|dsc[_-]?\d+|img[_-]?\d+|screenshot.*)$/i;

/**
 * Pure, deterministic analysis of one HTML document.
 * Returns score (0-100, renormalised over applicable checks), findings,
 * coverage counts and limitations. No legal determination is made.
 */
export function analyzeHtml(html, pageUrl = "") {
  const doc = stripNoise(String(html ?? ""));
  const findings = [];
  const add = (id, label, status, detail, weight, earned) =>
    findings.push({ id, label, status, detail, weight, earned: Math.round(earned * 10) / 10 });

  // Accessibility statement link
  const anchors = [...doc.matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a\s*>/gi)];
  let statementHref = null;
  for (const [, attrs, inner] of anchors) {
    const href = attr(attrs, "href") || "";
    const label = textOf(inner) + " " + (attr(attrs, "aria-label") || "");
    if (STATEMENT_RE.test(label) || /accessibility|barrierefreiheit/i.test(href)) {
      statementHref = href; break;
    }
  }
  if (statementHref !== null) {
    add("statement", "Accessibility statement link", "pass",
      "A statement link was detected on this page" + (statementHref ? " (" + statementHref.slice(0, 120) + ")" : "") + ". Its content was not assessed.", 20, 20);
  } else {
    add("statement", "Accessibility statement link", "fail",
      "No accessibility statement link was detected on this page. It may exist on another page or under a different label.", 20, 0);
  }

  // Image alt coverage (sample = every <img> in the fetched document)
  const imgs = [...doc.matchAll(/<img\b([^>]*)>/gi)].map((m) => m[1]);
  let missingAlt = 0, emptyAlt = 0, weakAlt = 0, goodAlt = 0;
  for (const attrs of imgs) {
    const alt = attr(attrs, "alt");
    if (alt === null) missingAlt++;
    else if (alt.trim() === "") emptyAlt++;
    else if (FILENAME_ALT_RE.test(alt.trim()) || GENERIC_ALT_RE.test(alt.trim())) weakAlt++;
    else goodAlt++;
  }
  if (imgs.length === 0) {
    add("alt", "Image alt text", "info", "No <img> elements were detected on this page, so alt coverage could not be sampled.", 0, 0);
  } else {
    const usable = goodAlt + emptyAlt; // empty alt = deliberately decorative
    const ratio = usable / imgs.length;
    const status = missingAlt === 0 && weakAlt === 0 ? "pass" : ratio >= 0.8 ? "warn" : "fail";
    add("alt", "Image alt text", status,
      imgs.length + " images sampled: " + goodAlt + " with descriptive alt, " + emptyAlt +
      " empty (treated as decorative), " + weakAlt + " filename/generic alt, " + missingAlt + " with no alt attribute.",
      25, 25 * Math.max(0, ratio - (weakAlt / imgs.length) * 0.5));
  }

  // Heading order
  const headings = [...doc.matchAll(/<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1\s*>/gi)]
    .map((m) => ({ level: Number(m[1]), text: textOf(m[2]) }));
  const h1s = headings.filter((h) => h.level === 1).length;
  let skips = 0;
  for (let i = 1; i < headings.length; i++) {
    if (headings[i].level > headings[i - 1].level + 1) skips++;
  }
  const emptyHeadings = headings.filter((h) => !h.text).length;
  if (headings.length === 0) {
    add("headings", "Heading structure", "fail", "No headings were detected on this page.", 15, 0);
  } else {
    let earned = 15;
    if (h1s === 0) earned -= 6; else if (h1s > 1) earned -= 3;
    earned -= Math.min(6, skips * 2);
    earned -= Math.min(3, emptyHeadings);
    add("headings", "Heading structure", earned >= 13 ? "pass" : earned >= 8 ? "warn" : "fail",
      headings.length + " headings detected, " + h1s + " × H1, " + skips + " skipped level(s), " + emptyHeadings + " empty heading(s).",
      15, Math.max(0, earned));
  }

  // Form label basics
  const labelFors = new Set(
    [...doc.matchAll(/<label\b([^>]*)>/gi)].map((m) => attr(m[1], "for")).filter(Boolean));
  const labelSpans = [...doc.matchAll(/<label\b[^>]*>([\s\S]*?)<\/label\s*>/gi)].map((m) => m[1]);
  const wrappedIds = new Set();
  const wrappedRaw = new Map(); // raw tag -> count (identical duplicates handled)
  for (const span of labelSpans) {
    for (const m of span.matchAll(/<(?:input|select|textarea)\b([^>]*)>/gi)) {
      const id = attr(m[1], "id"); if (id) wrappedIds.add(id);
      wrappedRaw.set(m[0], (wrappedRaw.get(m[0]) || 0) + 1);
    }
  }
  const fields = [...doc.matchAll(/<(input|select|textarea)\b([^>]*)>/gi)]
    .filter(([, tag, attrs]) => {
      if (tag.toLowerCase() !== "input") return true;
      const type = (attr(attrs, "type") || "text").toLowerCase();
      return !["hidden", "submit", "button", "reset", "image"].includes(type);
    });
  let labelled = 0, placeholderOnly = 0;
  for (const [raw, , attrs] of fields) {
    const id = attr(attrs, "id");
    const wrappedCount = wrappedRaw.get(raw) || 0;
    if (wrappedCount > 0) wrappedRaw.set(raw, wrappedCount - 1);
    const hasLabel = wrappedCount > 0 || (id && (labelFors.has(id) || wrappedIds.has(id))) ||
      (attr(attrs, "aria-label") || "").trim() !== "" ||
      (attr(attrs, "aria-labelledby") || "").trim() !== "" ||
      (attr(attrs, "title") || "").trim() !== "";
    if (hasLabel) labelled++;
    else if ((attr(attrs, "placeholder") || "").trim() !== "") placeholderOnly++;
  }
  if (fields.length === 0) {
    add("labels", "Form labels", "info", "No form fields were detected on this page, so labelling could not be sampled. Checkout fields usually live on a separate page.", 0, 0);
  } else {
    const ratio = labelled / fields.length;
    add("labels", "Form labels", ratio === 1 ? "pass" : ratio >= 0.7 ? "warn" : "fail",
      fields.length + " form field(s) sampled: " + labelled + " with a detected label or accessible name, " +
      placeholderOnly + " relying on placeholder text only, " + (fields.length - labelled - placeholderOnly) + " with neither detected.",
      20, 20 * ratio);
  }

  // html lang
  const langMatch = doc.match(/<html\b([^>]*)>/i);
  const lang = langMatch ? attr(langMatch[1], "lang") : null;
  if (lang && /^[a-z]{2,3}(-[a-z0-9]{2,8})*$/i.test(lang.trim())) {
    add("lang", "Page language", "pass", 'html lang="' + lang.trim() + '" was detected.', 8, 8);
  } else if (lang) {
    add("lang", "Page language", "warn", 'html lang="' + lang.slice(0, 30) + '" was detected but does not look like a standard language tag.', 8, 4);
  } else {
    add("lang", "Page language", "fail", "No html lang attribute was detected. Screen readers use it to pick pronunciation rules.", 8, 0);
  }

  // Title + meta
  const titleMatch = doc.match(/<title[^>]*>([\s\S]*?)<\/title\s*>/i);
  const title = titleMatch ? textOf(titleMatch[1]) : "";
  const metas = [...doc.matchAll(/<meta\b([^>]*)>/gi)].map((m) => m[1]);
  const metaDesc = metas.find((a) => (attr(a, "name") || "").toLowerCase() === "description");
  const metaViewport = metas.find((a) => (attr(a, "name") || "").toLowerCase() === "viewport");
  let metaEarned = 0;
  if (title.length >= 10) metaEarned += 6; else if (title.length > 0) metaEarned += 3;
  if (metaDesc && (attr(metaDesc, "content") || "").trim().length >= 30) metaEarned += 3;
  else if (metaDesc) metaEarned += 1.5;
  if (metaViewport) metaEarned += 3;
  add("meta", "Title & meta basics", metaEarned >= 10 ? "pass" : metaEarned >= 6 ? "warn" : "fail",
    (title ? 'Title detected ("' + title.slice(0, 80) + '"). ' : "No title was detected. ") +
    (metaDesc ? "Meta description detected. " : "No meta description was detected. ") +
    (metaViewport ? "Viewport meta detected." : "No viewport meta was detected."),
    12, metaEarned);

  const available = findings.reduce((s, f) => s + f.weight, 0);
  const earnedTotal = findings.reduce((s, f) => s + f.earned, 0);
  const score = available > 0 ? Math.round((earnedTotal / available) * 100) : 0;

  return {
    score,
    url: pageUrl,
    findings,
    coverage: {
      pages_scanned: 1,
      images_sampled: imgs.length,
      headings_sampled: headings.length,
      form_fields_sampled: fields.length,
      links_sampled: anchors.length,
    },
    limitations: [
      "One page was fetched as static HTML. JavaScript-rendered content, other pages (including checkout), keyboard flow, focus order, colour contrast and screen-reader behaviour were not assessed.",
      "Findings describe what was detected or not detected in the scanned page. They are a technical baseline signal, not a legal determination.",
      "Empty alt attributes were treated as deliberately decorative; whether that is correct needs human review.",
    ],
    disclaimer: "Continuous technical baseline monitoring. Not legal advice or a legal audit.",
  };
}

/* ---------------- guarded fetch ---------------- */

async function fetchHtmlGuarded(startUrl) {
  let current = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), FETCH_TIMEOUT_MS);
    let res;
    try {
      res = await fetch(current.toString(), {
        method: "GET",
        redirect: "manual",
        signal: ctrl.signal,
        headers: { "User-Agent": UA, Accept: "text/html,application/xhtml+xml" },
      });
    } catch (e) {
      clearTimeout(timer);
      return { ok: false, error: e && e.name === "AbortError" ? "fetch_timeout" : "fetch_failed" };
    }
    clearTimeout(timer);
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get("location");
      if (!loc || hop === MAX_REDIRECTS) return { ok: false, error: "too_many_redirects" };
      let next;
      try { next = new URL(loc, current); } catch { return { ok: false, error: "invalid_redirect" }; }
      const check = validateUrlForFetch(next.toString());
      if (!check.ok) return { ok: false, error: "redirect_" + check.error };
      current = check.url;
      continue;
    }
    if (!res.ok) return { ok: false, error: "upstream_status_" + res.status };
    const ctype = (res.headers.get("content-type") || "").toLowerCase();
    if (ctype && !ctype.includes("text/html") && !ctype.includes("application/xhtml")) {
      return { ok: false, error: "not_html" };
    }
    const declared = Number(res.headers.get("content-length") || 0);
    if (declared > MAX_HTML_BYTES) return { ok: false, error: "page_too_large" };
    // Stream with a hard cap so a lying/absent content-length cannot blow memory.
    const reader = res.body && res.body.getReader ? res.body.getReader() : null;
    if (!reader) {
      const text = await res.text();
      if (text.length > MAX_HTML_BYTES) return { ok: false, error: "page_too_large" };
      return { ok: true, html: text, finalUrl: current.toString() };
    }
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_HTML_BYTES) { try { await reader.cancel(); } catch {} return { ok: false, error: "page_too_large" }; }
      chunks.push(value);
    }
    const buf = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
    return { ok: true, html: new TextDecoder("utf-8", { fatal: false }).decode(buf), finalUrl: current.toString() };
  }
  return { ok: false, error: "too_many_redirects" };
}

/* ---------------- Cache API rate limit + scan cache (0 KV) ---------------- */

function cacheAvailable() {
  return typeof caches !== "undefined" && caches && caches.default;
}

// Best-effort fixed-window counter. Cache API is per-datacentre and racy;
// that is acceptable for abuse damping (not billing). IP is hashed, never stored raw.
async function rateLimit(request, bucket, limit) {
  if (!cacheAvailable()) return { allowed: true, remaining: limit };
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const windowKey = Math.floor(Date.now() / 3600_000);
  const id = (await sha256Hex(bucket + ":" + ip)).slice(0, 32);
  const key = new Request("https://ratelimit.accessproof.internal/" + bucket + "/" + id + "/" + windowKey);
  let count = 0;
  try {
    const hit = await caches.default.match(key);
    if (hit) count = Number(await hit.text()) || 0;
  } catch {}
  count += 1;
  try {
    await caches.default.put(key, new Response(String(count), {
      headers: { "Cache-Control": "public, max-age=3600" },
    }));
  } catch {}
  return { allowed: count <= limit, remaining: Math.max(0, limit - count) };
}

async function scanCacheGet(urlString) {
  if (!cacheAvailable()) return null;
  const id = await sha256Hex(urlString);
  try {
    const hit = await caches.default.match(new Request("https://scan.accessproof.internal/" + id));
    if (hit) return await hit.json();
  } catch {}
  return null;
}
async function scanCachePut(urlString, payload) {
  if (!cacheAvailable()) return;
  const id = await sha256Hex(urlString);
  try {
    await caches.default.put(
      new Request("https://scan.accessproof.internal/" + id),
      new Response(JSON.stringify(payload), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=" + SCAN_CACHE_TTL_S },
      }));
  } catch {}
}

/* ---------------- Polar webhook verification ---------------- */

async function hmacBytes(secretBytes, message) {
  const key = await crypto.subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}

/**
 * Verify a Polar webhook. Supports Standard Webhooks signing
 * (webhook-id / webhook-timestamp / webhook-signature: "v1,<base64>",
 * secret "whsec_<base64>") and a plain hex/base64 HMAC of the raw body
 * (x-polar-signature / polar-signature) for robustness.
 */
export async function verifyPolarSignature({ secret, headers, rawBody, nowSeconds }) {
  if (!secret) return false;
  const get = (n) => (typeof headers.get === "function" ? headers.get(n) : headers[n]) || "";
  const sigHeader = get("webhook-signature") || get("x-polar-signature") || get("polar-signature");
  if (!sigHeader) return false;
  const id = get("webhook-id");
  const ts = get("webhook-timestamp");
  const candidates = sigHeader.split(/\s+/).map((part) => {
    const comma = part.indexOf(",");
    return comma >= 0 ? part.slice(comma + 1) : part;
  }).filter(Boolean);
  if (candidates.length === 0) return false;

  const secretBytes = secret.startsWith("whsec_")
    ? b64ToBytes(secret.slice("whsec_".length))
    : enc.encode(secret);

  if (id && ts) {
    const tsNum = Number(ts);
    const now = nowSeconds ?? Math.floor(Date.now() / 1000);
    if (!Number.isFinite(tsNum) || Math.abs(now - tsNum) > 300) return false;
    const expected = bytesToB64(await hmacBytes(secretBytes, id + "." + ts + "." + rawBody));
    if (candidates.some((c) => timingSafeEqual(c, expected))) return true;
  }
  const digest = await hmacBytes(secretBytes, rawBody);
  const expectedHex = bytesToHex(digest);
  const expectedB64 = bytesToB64(digest);
  return candidates.some((c) => timingSafeEqual(c.toLowerCase(), expectedHex) || timingSafeEqual(c, expectedB64));
}

// Idempotency: in-memory only in v1 (per-isolate). TODO(D1): persist event
// ids in D1 `webhook_events` when paid pilots start, so replays across
// isolates/datacentres are also deduplicated.
const seenEventIds = new Set();
function markEventSeen(id) {
  if (!id) return false;
  if (seenEventIds.has(id)) return true;
  seenEventIds.add(id);
  if (seenEventIds.size > 1000) {
    const first = seenEventIds.values().next().value;
    seenEventIds.delete(first);
  }
  return false;
}

async function telegramAlert(env, text) {
  if (!env.TELEGRAM_BOT_TOKEN) return;
  try {
    await fetch("https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/sendMessage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ chat_id: TELEGRAM_CHAT_ID, text, disable_web_page_preview: true }),
    });
  } catch { /* never surface token-bearing errors */ }
}

/* ---------------- badge ---------------- */

export function badgeSvg(scoreRaw, dateRaw) {
  let score = Number(scoreRaw);
  if (!Number.isFinite(score)) score = 0;
  score = Math.max(0, Math.min(100, Math.round(score)));
  const today = new Date().toISOString().slice(0, 10);
  const date = /^\d{4}-\d{2}-\d{2}$/.test(String(dateRaw || "")) ? String(dateRaw) : today;
  const color = score >= 80 ? "#0F766E" : score >= 55 ? "#B45309" : "#B91C1C";
  const label = "AccessProof baseline";
  const value = score + "/100 · " + date;
  const w1 = 148, w2 = 118, w = w1 + w2;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="28" role="img" aria-label="${label}: ${escapeHtml(value)}">
<title>${label}: ${escapeHtml(value)}</title>
<rect width="${w}" height="28" rx="6" fill="#0B0D12"/>
<rect x="${w1}" width="${w2}" height="28" rx="6" fill="${color}"/>
<rect x="${w1}" width="6" height="28" fill="${color}"/>
<path d="M14 5 L21 7.5 V13 C21 18 17.8 21.4 14 23 C10.2 21.4 7 18 7 13 V7.5 Z" fill="none" stroke="#FFFFFF" stroke-width="1.6"/>
<path d="M11 13.6 L13.2 15.8 L17.2 11.4" fill="none" stroke="#2DD4BF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
<text x="27" y="18" font-family="Verdana,Geneva,sans-serif" font-size="11" fill="#FFFFFF">${label}</text>
<text x="${w1 + w2 / 2}" y="18" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" font-size="11" font-weight="bold" fill="#FFFFFF">${escapeHtml(value)}</text>
</svg>`;
}

/* ---------------- landing page ---------------- */

const SHIELD_SVG = `<svg class="mark" viewBox="0 0 256 256" aria-hidden="true" focusable="false"><rect width="256" height="256" rx="57.6" fill="#0B0D12"/><path fill-rule="evenodd" fill="#FFFFFF" d="M56 168 L56 124 A72 72 0 0 1 200 124 L200 168 L172 208 L128 184 L84 208 Z M84 176 L84 124 A44 44 0 0 1 172 124 L172 176 L128 152 Z"/><path d="M105 133 L122 150 L153 110" fill="none" stroke="#2F7DFF" stroke-width="17" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

function landingHtml(origin, nonce) {
  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "SoftwareApplication",
        name: "AccessProof for WooCommerce",
        applicationCategory: "BusinessApplication",
        operatingSystem: "WordPress, WooCommerce",
        url: origin + "/",
        description: "Audits a WooCommerce catalog and checkout for accessibility technical-baseline gaps — product image alt text, checkout labels, heading order and accessibility-statement presence — with dated evidence packs and drift monitoring. Continuous technical baseline monitoring. Not legal advice or a legal audit.",
        offers: [
          { "@type": "Offer", name: "Store", price: "29", priceCurrency: "USD", url: origin + "/#pricing" },
          { "@type": "Offer", name: "Agency", price: "79", priceCurrency: "USD", url: origin + "/#pricing" },
        ],
        author: { "@type": "Organization", name: "OmniLertLab", email: CONTACT },
      },
      {
        "@type": "FAQPage",
        mainEntity: [
          { "@type": "Question", name: "What does the free grader check?", acceptedAnswer: { "@type": "Answer", text: "One page, fetched as static HTML: accessibility-statement link presence, image alt-text coverage, heading order, form label basics, page language, and title/meta basics. Findings are reported as detected or not detected, with coverage and limitations." } },
          { "@type": "Question", name: "Does AccessProof certify my store?", acceptedAnswer: { "@type": "Answer", text: "No. AccessProof is continuous technical baseline monitoring and dated evidence. It is not legal advice or a legal audit, and no automated check can assess keyboard flow, contrast in context, or screen-reader experience." } },
          { "@type": "Question", name: "What does the paid plan add?", acceptedAnswer: { "@type": "Answer", text: "Weekly re-scans, drift alerts when new products or images break your baseline, and a dated evidence pack: findings, fixes, statement version, scan history and manual-review items." } },
        ],
      },
    ],
  }).replaceAll("<", "\\u003c");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AccessProof for WooCommerce — accessibility baseline evidence, not guesswork</title>
<meta name="description" content="Free zero-login grader plus a WooCommerce plugin that audits catalog alt text, checkout labels and your accessibility statement — with dated evidence packs and drift alerts. Not legal advice or a legal audit.">
<link rel="canonical" href="${origin}/">
<meta property="og:title" content="AccessProof for WooCommerce">
<meta property="og:description" content="Check your store's accessibility technical baseline in seconds. Dated evidence, drift alerts, honest limitations.">
<meta property="og:type" content="website">
<meta property="og:url" content="${origin}/">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48'%3E%3Crect width='48' height='48' rx='11' fill='%230B0D12'/%3E%3Cpath d='M24 7 L37 12 V23 C37 32 31.5 38 24 40 C16.5 38 11 32 11 23 V12 Z' fill='none' stroke='%23FFFFFF' stroke-width='3'/%3E%3Cpath d='M17.5 24.5 L22 29 L31 19.5' fill='none' stroke='%232DD4BF' stroke-width='3.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<script type="application/ld+json">${jsonLd}</script>
<style nonce="${nonce}">
:root{--bg:#F7F5F0;--surface:#FFFFFF;--ink:#0B0D12;--muted:#4B5563;--line:#E2DED3;--accent:#1D4ED8;--accent-ink:#FFFFFF;--warn:#B45309;--fail:#B91C1C;--chip:#EFEBE0;--shadow:0 1px 2px rgba(11,13,18,.06),0 12px 32px -12px rgba(11,13,18,.18)}
@media(prefers-color-scheme:dark){:root{--bg:#0B0D12;--surface:#12151C;--ink:#F4F2EC;--muted:#9AA3B2;--line:#232936;--accent:#2F7DFF;--accent-ink:#FFFFFF;--warn:#F59E0B;--fail:#F87171;--chip:#1A1F29;--shadow:0 1px 2px rgba(0,0,0,.4),0 16px 40px -16px rgba(0,0,0,.7)}}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums}
a{color:var(--accent);text-underline-offset:3px}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px;border-radius:4px}
.wrap{max-width:1060px;margin:0 auto;padding:0 20px}
header{position:sticky;top:0;z-index:10;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.nav{display:flex;align-items:center;gap:12px;padding:14px 0}
.brand{display:flex;align-items:center;gap:10px;font-weight:750;letter-spacing:-.02em;color:var(--ink);text-decoration:none;font-size:18px}
.mark{width:30px;height:30px;flex:none}
.brand small{font-weight:550;color:var(--muted);letter-spacing:0}
.nav nav{margin-left:auto;display:flex;gap:20px;font-size:14.5px}
.nav nav a{color:var(--muted);text-decoration:none;font-weight:600}
.nav nav a:hover{color:var(--ink)}
@media(max-width:640px){.nav nav a:not(.cta-link){display:none}}
.hero{padding:64px 0 40px}
.eyebrow{display:inline-flex;gap:8px;align-items:center;font-size:12.5px;font-weight:700;letter-spacing:.09em;text-transform:uppercase;color:var(--accent);border:1px solid var(--line);background:var(--surface);border-radius:999px;padding:6px 12px}
h1{font-size:clamp(34px,6vw,58px);line-height:1.04;letter-spacing:-.032em;margin:22px 0 16px;max-width:15ch}
h1 em{font-style:normal;color:var(--accent)}
.lede{font-size:clamp(17px,2.4vw,20px);color:var(--muted);max-width:62ch;margin:0 0 30px}
.grader{background:var(--surface);border:1px solid var(--line);border-radius:18px;box-shadow:var(--shadow);padding:22px}
.grader label{font-weight:700;display:block;margin-bottom:8px}
.grader .row{display:flex;gap:10px}
.grader input{flex:1;min-width:0;font:inherit;padding:14px 16px;border:1.5px solid var(--line);border-radius:12px;background:var(--bg);color:var(--ink)}
.grader input::placeholder{color:var(--muted)}
button{font:inherit;font-weight:700;border:0;border-radius:12px;padding:14px 22px;background:var(--accent);color:var(--accent-ink);cursor:pointer;transition:transform .12s ease,filter .12s ease}
button:hover{filter:brightness(1.07)}
button:active{transform:translateY(1px) scale(.99)}
button[disabled]{opacity:.55;cursor:wait}
.hint{font-size:13.5px;color:var(--muted);margin:10px 0 0}
@media(max-width:560px){.grader .row{flex-direction:column}button{width:100%}}
.result{margin-top:20px;border-top:1px solid var(--line);padding-top:20px}
.result[hidden]{display:none}
.score-row{display:flex;gap:20px;align-items:center;flex-wrap:wrap}
.score{font-size:56px;font-weight:800;letter-spacing:-.04em;line-height:1}
.score small{font-size:20px;color:var(--muted);font-weight:650}
.bar{height:10px;background:var(--chip);border-radius:999px;overflow:hidden;flex:1;min-width:160px}
.bar i{display:block;height:100%;width:0;background:var(--accent);border-radius:999px;transition:width .7s cubic-bezier(.22,1,.36,1)}
.findings{list-style:none;margin:18px 0 0;padding:0;display:grid;gap:10px}
.findings li{display:flex;gap:12px;border:1px solid var(--line);border-radius:12px;padding:13px 15px;background:var(--bg)}
.tag{flex:none;height:fit-content;font-size:11px;font-weight:800;letter-spacing:.06em;text-transform:uppercase;padding:3px 8px;border-radius:999px;border:1px solid var(--line)}
.tag.pass{color:var(--accent)} .tag.warn{color:var(--warn)} .tag.fail{color:var(--fail)} .tag.info{color:var(--muted)}
.findings b{display:block}
.findings p{margin:2px 0 0;color:var(--muted);font-size:14.5px}
.limits{font-size:13.5px;color:var(--muted);margin-top:16px}
.limits li{margin:4px 0}
.share{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px;align-items:center}
.share code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--chip);padding:8px 10px;border-radius:8px;overflow-wrap:anywhere}
.share button{background:var(--chip);color:var(--ink);padding:9px 14px;font-size:14px}
.error{color:var(--fail);font-weight:650;margin-top:14px}
section{padding:52px 0}
h2{font-size:clamp(26px,4vw,36px);letter-spacing:-.025em;line-height:1.12;margin:0 0 12px}
.sub{color:var(--muted);max-width:66ch;margin:0 0 30px}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
@media(max-width:820px){.grid{grid-template-columns:1fr}}
.card{background:var(--surface);border:1px solid var(--line);border-radius:16px;padding:22px;transition:transform .15s ease,box-shadow .15s ease}
.card:hover{transform:translateY(-2px);box-shadow:var(--shadow)}
.card .num{font:700 13px ui-monospace,Menlo,monospace;color:var(--accent)}
.card h3{margin:8px 0 8px;font-size:19px;letter-spacing:-.015em}
.card p{margin:0;color:var(--muted);font-size:15px}
table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--line);border-radius:16px;overflow:hidden;font-size:15px}
th,td{text-align:left;padding:13px 16px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12.5px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted)}
tr:last-child td{border-bottom:0}
td:first-child{font-weight:650;white-space:nowrap}
@media(max-width:560px){td:first-child{white-space:normal}}
.toggle{display:inline-flex;background:var(--chip);border-radius:999px;padding:4px;gap:4px;margin-bottom:22px}
.toggle button{background:transparent;color:var(--muted);padding:8px 18px;border-radius:999px;width:auto}
.toggle button[aria-pressed="true"]{background:var(--surface);color:var(--ink);box-shadow:var(--shadow)}
.plans{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:720px){.plans{grid-template-columns:1fr}}
.plan{background:var(--surface);border:1px solid var(--line);border-radius:18px;padding:26px}
.plan.featured{border:2px solid var(--accent)}
.plan h3{margin:0;font-size:20px}
.price{font-size:44px;font-weight:800;letter-spacing:-.035em;margin:12px 0 2px}
.price small{font-size:16px;color:var(--muted);font-weight:600}
.plan ul{margin:16px 0 22px;padding-left:20px;color:var(--muted)}
.plan li{margin:7px 0}
.plan a.buy{display:block;text-align:center;text-decoration:none;font-weight:750;background:var(--accent);color:var(--accent-ink);border-radius:12px;padding:14px;transition:transform .12s ease,filter .12s ease}
.plan a.buy:hover{filter:brightness(1.07)}
.plan a.buy:active{transform:translateY(1px)}
.todo{font-size:12.5px;color:var(--warn);font-weight:650;text-align:center;margin:10px 0 0}
details{border:1px solid var(--line);border-radius:14px;background:var(--surface);padding:16px 20px;margin-bottom:10px}
summary{font-weight:700;cursor:pointer}
details p{color:var(--muted);margin:10px 0 2px}
footer{border-top:1px solid var(--line);padding:34px 0 44px;color:var(--muted);font-size:14px}
footer .brand{font-size:16px;margin-bottom:10px}
@media(prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}
</style>
</head>
<body>
<header><div class="wrap nav">
<a class="brand" href="/">${SHIELD_SVG}AccessProof <small>for WooCommerce</small></a>
<nav aria-label="Primary">
<a href="#how">How it works</a><a href="#evidence">Evidence pack</a><a href="#pricing">Pricing</a><a href="#faq">FAQ</a>
<a class="cta-link" href="#grader">Free grader</a>
</nav></div></header>

<main>
<div class="wrap hero">
<span class="eyebrow">EAA technical baseline · WooCommerce</span>
<h1>Know what your store <em>actually</em> shows. Prove it with dates.</h1>
<p class="lede">AccessProof audits your catalog's alt text, checkout labels, heading order and accessibility statement — then keeps a dated evidence trail as products change. Start with the free grader. No account, no overlay, no invented promises.</p>

<div class="grader" id="grader">
<form id="scan-form">
<label for="scan-url">Check a store page — free, zero-login</label>
<div class="row">
<input id="scan-url" name="url" type="url" inputmode="url" autocomplete="url" placeholder="https://your-store.example/" required>
<button type="submit" id="scan-btn">Run check</button>
</div>
<p class="hint">One page, fetched as static HTML. Findings say what was detected or not detected — with coverage and limitations on every result.</p>
</form>
<p class="error" id="scan-error" role="alert" hidden></p>
<div class="result" id="scan-result" hidden aria-live="polite">
<div class="score-row">
<div class="score"><span id="score-num">–</span><small>/100</small></div>
<div class="bar" role="img" aria-label="Baseline score bar"><i id="score-bar"></i></div>
<div id="score-meta" class="hint"></div>
</div>
<ul class="findings" id="findings"></ul>
<div class="limits"><strong>Coverage &amp; limitations</strong><ul id="limits"></ul></div>
<div class="share">
<button type="button" id="copy-report">Copy report link</button>
<code id="badge-code"></code>
</div>
</div>
</div>
</div>

<section id="how"><div class="wrap">
<h2>Three layers, one honest trail</h2>
<p class="sub">The free plugin does the catalog work inside wp-admin. The paid service watches for drift and keeps the dated record — the part that matters when someone asks what your store looked like, and when.</p>
<div class="grid">
<article class="card"><span class="num">01 · FREE PLUGIN</span><h3>Audit the catalog, fix in place</h3><p>Missing, filename-only, duplicated and title-repeated alt text across products and variations; checkout label and error basics; heading order; icon-only controls; statement presence. Merchant-approved alt drafts from product attributes — you approve every word.</p></article>
<article class="card"><span class="num">02 · STATEMENT</span><h3>Generated from findings</h3><p>Your accessibility statement is drafted from what was actually detected, including unresolved manual-review items. No boilerplate claiming more than the scan supports.</p></article>
<article class="card"><span class="num">03 · MONITORING</span><h3>Drift alerts + evidence</h3><p>Weekly re-scans catch new products and images breaking your baseline. Every scan, fix and statement version lands in a dated evidence pack you can hand to a client, a marketplace, or an authority.</p></article>
</div></div></section>

<section id="evidence"><div class="wrap">
<h2>What an evidence pack contains</h2>
<p class="sub">Dated, reproducible, and explicit about what was not assessed. Enforcement in the EU has already produced fines for missing statements and court orders with daily penalties — a dated trail is the difference between scrambling and answering.</p>
<table>
<thead><tr><th>Section</th><th>Contents</th></tr></thead>
<tbody>
<tr><td>Findings</td><td>Per-check detected / not detected results with sampled counts (images, headings, form fields) and the pages covered.</td></tr>
<tr><td>Fixes</td><td>What changed between scans, with dates — alt text approved, labels added, statement updated.</td></tr>
<tr><td>Statement version</td><td>The exact statement text in force on each date, generated from findings.</td></tr>
<tr><td>Scan history</td><td>Every scan timestamp and score, so progress (or drift) is visible at a glance.</td></tr>
<tr><td>Manual review</td><td>Items automation cannot judge — keyboard flow, focus order, contrast in context — listed openly, never silently passed.</td></tr>
</tbody></table>
</div></section>

<section id="pricing"><div class="wrap">
<h2>Pricing</h2>
<p class="sub">The plugin and grader are free. Paid plans are the external monitoring and evidence service. Annual billing is two months free. Cancel anytime; your evidence packs remain yours.</p>
<div class="toggle" role="group" aria-label="Billing period">
<button type="button" id="bill-monthly" aria-pressed="true">Monthly</button>
<button type="button" id="bill-annual" aria-pressed="false">Annual · 2 months free</button>
</div>
<div class="plans">
<article class="plan">
<h3>Store</h3>
<div class="price">$<span data-price data-monthly="29" data-annual="290">29</span><small data-per data-monthly="/month" data-annual="/year">/month</small></div>
<p class="hint">One WooCommerce store.</p>
<ul><li>Weekly re-scan of catalog, checkout basics and statement</li><li>Drift alerts when new products or images break the baseline</li><li>Dated evidence pack (findings, fixes, statement versions, history)</li><li>Manual-review checklist kept current</li></ul>
<a class="buy" data-checkout data-monthly="${POLAR_LINKS.storeMonthly}" data-annual="${POLAR_LINKS.storeAnnual}" href="#pricing">Start Store plan</a>
</article>
<article class="plan featured">
<h3>Agency</h3>
<div class="price">$<span data-price data-monthly="79" data-annual="790">79</span><small data-per data-monthly="/month" data-annual="/year">/month</small></div>
<p class="hint">Five stores, built for client work.</p>
<ul><li>Everything in Store, for 5 stores</li><li>White-label evidence reports under your brand</li><li>Portfolio view across all client stores</li><li>Bulk prospect scans for pitches</li></ul>
<a class="buy" data-checkout data-monthly="${POLAR_LINKS.agencyMonthly}" data-annual="${POLAR_LINKS.agencyAnnual}" href="#pricing">Start Agency plan</a>
</article>
</div>
<p class="hint" style="margin-top:16px">Affiliates earn 30% recurring. Write to <a href="mailto:${CONTACT}">${CONTACT}</a>.</p>
</div></section>

<section id="faq"><div class="wrap">
<h2>Questions, answered plainly</h2>
<p class="sub"></p>
<details><summary>What does the free grader actually check?</summary><p>One page fetched as static HTML: accessibility-statement link presence, image alt-text coverage, heading order, form label basics, page language, and title/meta basics. Each finding states what was detected or not detected, how much was sampled, and what was not assessed.</p></details>
<details><summary>Does AccessProof certify my store?</summary><p>No — and be wary of anyone who says an automated tool can. AccessProof is continuous technical baseline monitoring and dated evidence. It is not legal advice or a legal audit. Keyboard flow, focus order, contrast in context and screen-reader experience need human review; we list those items openly instead of passing them silently.</p></details>
<details><summary>Is this an overlay widget?</summary><p>No. There is no overlay and no injected script on your storefront. The plugin audits your real catalog and checkout data in wp-admin, and fixes are real content changes you approve.</p></details>
<details><summary>What does the paid plan add over the free plugin?</summary><p>Time. Weekly re-scans, drift alerts when new products or images break your baseline, and a dated evidence pack: findings, fixes, statement versions, scan history and manual-review items. The free plugin is complete locally; the paid layer is the external monitoring service.</p></details>
<details><summary>Which stores is this for?</summary><p>WooCommerce stores selling to EU consumers, and agencies looking after them. The European Accessibility Act has applied since 28 June 2025; first reported fines were for missing accessibility statements.</p></details>
</div></section>
</main>

<footer><div class="wrap">
<a class="brand" href="/">${SHIELD_SVG}AccessProof</a>
<p>Mehraban Hamavandy (trading as OmniLertLab) · London, United Kingdom · <a href="mailto:${CONTACT}">${CONTACT}</a></p>
<p>Continuous technical baseline monitoring. Not legal advice or a legal audit.</p>
</div></footer>

<script nonce="${nonce}">
(function(){
"use strict";
var form=document.getElementById("scan-form"),input=document.getElementById("scan-url"),
btn=document.getElementById("scan-btn"),err=document.getElementById("scan-error"),
box=document.getElementById("scan-result");
function esc(s){return String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");}
function showError(msg){err.textContent=msg;err.hidden=false;box.hidden=true;}
function render(data,scannedUrl){
  err.hidden=true;box.hidden=false;
  document.getElementById("score-num").textContent=data.score;
  var bar=document.getElementById("score-bar");
  bar.style.width="0";requestAnimationFrame(function(){bar.style.width=data.score+"%";});
  bar.style.background=data.score>=80?"var(--accent)":(data.score>=55?"var(--warn)":"var(--fail)");
  var cov=data.coverage||{};
  document.getElementById("score-meta").textContent="Scanned "+(data.final_url||scannedUrl)+" · "+(cov.images_sampled||0)+" images, "+(cov.headings_sampled||0)+" headings, "+(cov.form_fields_sampled||0)+" form fields sampled"+(data.cached?" · cached result":"");
  document.getElementById("findings").innerHTML=(data.findings||[]).map(function(f){
    return "<li><span class='tag "+esc(f.status)+"'>"+esc(f.status)+"</span><div><b>"+esc(f.label)+"</b><p>"+esc(f.detail)+"</p></div></li>";
  }).join("");
  document.getElementById("limits").innerHTML=(data.limitations||[]).map(function(l){return "<li>"+esc(l)+"</li>";}).join("");
  var date=new Date().toISOString().slice(0,10);
  document.getElementById("badge-code").textContent='<img src="'+location.origin+"/badge.svg?score="+data.score+"&date="+date+'" alt="AccessProof baseline '+data.score+'/100, '+date+'">';
  box.scrollIntoView({behavior:"smooth",block:"nearest"});
}
function run(url){
  btn.disabled=true;btn.textContent="Checking…";err.hidden=true;
  fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:url})})
  .then(function(r){return r.json().then(function(d){return{ok:r.ok,d:d};});})
  .then(function(x){
    if(!x.ok){showError("That check could not run ("+(x.d.error||"unknown error")+"). Confirm the URL is a public http(s) page and try again.");return;}
    render(x.d,url);
    history.replaceState(null,"","/?url="+encodeURIComponent(url)+"#grader");
  })
  .catch(function(){showError("Network error while running the check. Please try again.");})
  .finally(function(){btn.disabled=false;btn.textContent="Run check";});
}
form.addEventListener("submit",function(e){e.preventDefault();var v=input.value.trim();if(v)run(v);});
document.getElementById("copy-report").addEventListener("click",function(){
  var link=location.origin+"/?url="+encodeURIComponent(input.value.trim())+"#grader";
  if(navigator.clipboard)navigator.clipboard.writeText(link);
  this.textContent="Copied";var b=this;setTimeout(function(){b.textContent="Copy report link";},1600);
});
var monthly=document.getElementById("bill-monthly"),annual=document.getElementById("bill-annual");
function setBilling(mode){
  monthly.setAttribute("aria-pressed",mode==="monthly"?"true":"false");
  annual.setAttribute("aria-pressed",mode==="annual"?"true":"false");
  document.querySelectorAll("[data-price]").forEach(function(el){el.textContent=el.getAttribute("data-"+mode);});
  document.querySelectorAll("[data-per]").forEach(function(el){el.textContent=el.getAttribute("data-"+mode);});
  document.querySelectorAll("[data-checkout]").forEach(function(el){
    var href=el.getAttribute("data-"+mode);
    el.setAttribute("href",href.indexOf("TODO_POLAR")===0?"#pricing":href);
  });
}
monthly.addEventListener("click",function(){setBilling("monthly");});
annual.addEventListener("click",function(){setBilling("annual");});
setBilling("monthly");
var preset=new URLSearchParams(location.search).get("url");
if(preset){input.value=preset;run(preset);}
})();
</script>
</body>
</html>`;
}

/* ---------------- HTTP layer ---------------- */

function securityHeaders(nonce) {
  const csp = [
    "default-src 'self'",
    nonce ? "script-src 'nonce-" + nonce + "'" : "script-src 'none'",
    nonce ? "style-src 'nonce-" + nonce + "'" : "style-src 'none'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");
  return {
    "Content-Security-Policy": csp,
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Cross-Origin-Opener-Policy": "same-origin",
  };
}

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...securityHeaders(), ...extra },
  });
}
function text(body, contentType, status = 200, cache = "public, max-age=3600") {
  return new Response(body, {
    status,
    headers: { "Content-Type": contentType, "Cache-Control": cache, ...securityHeaders() },
  });
}

async function readJsonBody(request, maxBytes = 8192) {
  const raw = await request.text();
  if (raw.length > maxBytes) return { error: "body_too_large" };
  try { return { value: JSON.parse(raw || "{}") }; }
  catch { return { error: "invalid_json" }; }
}

async function handleScan(request, env, ctx) {
  const rl = await rateLimit(request, "scan", SCAN_RATE_LIMIT);
  if (!rl.allowed) return json({ error: "rate_limited", retry_after_seconds: 3600 }, 429, { "Retry-After": "3600" });
  const { value, error } = await readJsonBody(request);
  if (error) return json({ error }, 400);
  const check = validateUrlForFetch(value && value.url);
  if (!check.ok) return json({ error: check.error }, 400);

  const cacheKey = check.url.toString();
  const cached = await scanCacheGet(cacheKey);
  if (cached) return json({ ...cached, cached: true });

  const fetched = await fetchHtmlGuarded(check.url);
  if (!fetched.ok) return json({ error: fetched.error }, 502);

  const result = analyzeHtml(fetched.html, cacheKey);
  const payload = {
    ...result,
    final_url: fetched.finalUrl,
    scanned_at: new Date().toISOString(),
    cached: false,
    badge_url: "/badge.svg?score=" + result.score + "&date=" + new Date().toISOString().slice(0, 10),
  };
  const put = scanCachePut(cacheKey, payload);
  if (ctx && ctx.waitUntil) ctx.waitUntil(put); else await put;
  return json(payload);
}

async function handleLicenseValidate(request, env) {
  const rl = await rateLimit(request, "license", LICENSE_RATE_LIMIT);
  if (!rl.allowed) return json({ valid: false, reason: "rate_limited" }, 429, { "Retry-After": "3600" });
  const { value, error } = await readJsonBody(request);
  if (error) return json({ valid: false, reason: error }, 400);
  const rawKey = value && typeof value.key === "string" ? value.key : (value && typeof value.license_key === "string" ? value.license_key : "");
  const key = rawKey.trim();
  if (!key || key.length > 512) return json({ valid: false, reason: "missing_key" }, 400);
  if (!env.POLAR_ACCESS_TOKEN) return json({ valid: false, reason: "not_configured" });

  // Benefit id -> tier mapping, e.g. POLAR_BENEFIT_TIERS={"<benefit_id>":"store"}
  let tiers = {};
  try { tiers = JSON.parse(env.POLAR_BENEFIT_TIERS || "{}"); } catch { tiers = {}; }

  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  let res;
  try {
    const body = { key };
    if (env.POLAR_ORGANIZATION_ID) body.organization_id = env.POLAR_ORGANIZATION_ID;
    res = await fetch("https://api.polar.sh/v1/license-keys/validate", {
      method: "POST",
      signal: ctrl.signal,
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + env.POLAR_ACCESS_TOKEN,
      },
      body: JSON.stringify(body),
    });
  } catch {
    clearTimeout(timer);
    return json({ valid: false, reason: "upstream_unreachable" }, 502);
  }
  clearTimeout(timer);
  if (res.status === 404 || res.status === 422) return json({ valid: false, reason: "not_found" });
  if (!res.ok) return json({ valid: false, reason: "upstream_error" }, 502);
  let data;
  try { data = await res.json(); } catch { return json({ valid: false, reason: "upstream_error" }, 502); }

  const status = String(data.status || "").toLowerCase();
  const expiresAt = data.expires_at || null;
  const expired = expiresAt ? Date.parse(expiresAt) < Date.now() : false;
  const valid = (status === "granted" || status === "active" || status === "") && !expired && data.valid !== false;
  const benefitId = data.benefit_id || (data.benefit && data.benefit.id) || null;
  return json({
    valid,
    tier: valid ? (tiers[benefitId] || "unknown") : null,
    plan: valid ? (tiers[benefitId] || "unknown") : null,
    status: status || null,
    expires_at: expiresAt,
    ...(valid ? {} : { reason: expired ? "expired" : "not_active" }),
  });
}

async function handlePolarWebhook(request, env, ctx) {
  const rawBody = await request.text();
  if (rawBody.length > 262_144) return json({ error: "body_too_large" }, 413);
  if (!env.POLAR_WEBHOOK_SECRET) return json({ error: "not_configured" }, 503);
  const ok = await verifyPolarSignature({
    secret: env.POLAR_WEBHOOK_SECRET,
    headers: request.headers,
    rawBody,
  });
  if (!ok) return json({ error: "invalid_signature" }, 401);

  let event;
  try { event = JSON.parse(rawBody); } catch { return json({ error: "invalid_json" }, 400); }
  const type = String(event.type || "");
  const data = event.data || {};
  const eventId = request.headers.get("webhook-id") || event.id || (type + ":" + (data.id || ""));
  if (markEventSeen(eventId)) return json({ ok: true, duplicate: true });

  if (type === "order.created" || type === "subscription.created") {
    const amount = typeof data.amount === "number" ? data.amount
      : typeof data.total_amount === "number" ? data.total_amount : null;
    const currency = String(data.currency || "usd").toUpperCase();
    const product = (data.product && data.product.name) || data.product_name || "AccessProof";
    const amountText = amount !== null ? " " + currency + " " + (amount / 100).toFixed(2) : "";
    const alert = telegramAlert(env,
      "[ACCESSPROOF] 💸 SALE " + type + " — " + String(product).slice(0, 80) + amountText);
    if (ctx && ctx.waitUntil) ctx.waitUntil(alert); else await alert;
  }
  return json({ ok: true });
}

export async function handleRequest(request, env = {}, ctx = null) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const origin = url.origin;

  if (path === "/" && method === "GET") {
    const nonce = bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
    return new Response(landingHtml(origin, nonce), {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "public, max-age=300, s-maxage=3600",
        ...securityHeaders(nonce),
      },
    });
  }
  if (path === "/health" && method === "GET") {
    return json({
      ok: true, service: SERVICE, version: VERSION, time: new Date().toISOString(),
      polar_configured: Boolean(env.POLAR_ACCESS_TOKEN),
      webhook_configured: Boolean(env.POLAR_WEBHOOK_SECRET),
      telegram_configured: Boolean(env.TELEGRAM_BOT_TOKEN),
    });
  }
  if (path === "/api/scan") {
    if (method !== "POST") return json({ error: "method_not_allowed" }, 405, { Allow: "POST" });
    return handleScan(request, env, ctx);
  }
  if (path === "/api/license/validate") {
    if (method !== "POST") return json({ valid: false, reason: "method_not_allowed" }, 405, { Allow: "POST" });
    return handleLicenseValidate(request, env);
  }
  if (path === "/webhooks/polar") {
    if (method !== "POST") return json({ error: "method_not_allowed" }, 405, { Allow: "POST" });
    return handlePolarWebhook(request, env, ctx);
  }
  if (path === "/badge.svg" && method === "GET") {
    return text(badgeSvg(url.searchParams.get("score"), url.searchParams.get("date")),
      "image/svg+xml; charset=utf-8", 200, "public, max-age=86400");
  }
  if (path === "/llms.txt" && method === "GET") {
    return text([
      "# AccessProof for WooCommerce",
      "",
      "> Audits a WooCommerce catalog and checkout for accessibility technical-baseline gaps (product image alt text, checkout labels, heading order, accessibility-statement presence) and keeps dated evidence packs with drift monitoring.",
      "> Continuous technical baseline monitoring. Not legal advice or a legal audit.",
      "",
      "## Key pages",
      "- [Home and free grader](" + origin + "/): zero-login URL check with detected/not-detected findings, coverage and limitations.",
      "- [Pricing](" + origin + "/#pricing): Store $29/month ($290/year), Agency $79/month for 5 stores ($790/year). Free plugin and grader.",
      "- [FAQ](" + origin + "/#faq)",
      "",
      "## API",
      "- POST /api/scan {\"url\": \"https://example.com/\"} — deterministic one-page baseline check.",
      "- GET /health — service status.",
      "",
      "Contact: " + CONTACT + " · Mehraban Hamavandy (trading as OmniLertLab), London, United Kingdom.",
      "",
    ].join("\n"), "text/plain; charset=utf-8");
  }
  if (path === "/robots.txt" && method === "GET") {
    return text("User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /webhooks/\nSitemap: " + origin + "/sitemap.xml\n",
      "text/plain; charset=utf-8");
  }
  if (path === "/sitemap.xml" && method === "GET") {
    const today = new Date().toISOString().slice(0, 10);
    return text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
      "  <url><loc>" + origin + "/</loc><lastmod>" + today + "</lastmod><changefreq>weekly</changefreq><priority>1.0</priority></url>\n</urlset>\n",
      "application/xml; charset=utf-8");
  }
  if (path === "/favicon.ico" && method === "GET") {
    return text(badgeSvg(100, new Date().toISOString().slice(0, 10)), "image/svg+xml; charset=utf-8");
  }
  return json({ error: "not_found" }, 404);
}

export default {
  fetch(request, env, ctx) {
    return handleRequest(request, env || {}, ctx || null).catch(() =>
      json({ error: "internal_error" }, 500));
  },
};
