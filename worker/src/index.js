// AccessProof for WooCommerce — single Cloudflare Worker.
// Landing + zero-login grader + scan API + Polar license/webhook wiring +
// paid fulfillment MVP (site registration, scan-now, dated evidence pages).
// Plain JS module, no build step. 0 KV writes, 0 Cron Triggers.
// Claim rule: findings are "detected / not detected" with coverage +
// limitations. This service never certifies a site and never makes a
// legal determination.
//
// Checkout status: paid checkout CTAs are intentionally pulled (founding
// pilot mailto only) until fulfillment passes QA. Do not re-add buy links
// here; Polar checkout URLs live in STATE.json, not in this file.

export const VERSION = "1.3.0";
const SERVICE = "accessproof";
const CONTACT = "hi@omnilert.tech";
const ENTITY = "Mehraban Hamavandy (trading as OmniLertLab) · London, United Kingdom";
const TELEGRAM_CHAT_ID = "-1005765585746";
const UA = "AccessProof-Grader/1.3 (+https://accessproof.omnilert.tech; " + CONTACT + ")";
const PLUGIN_REPO_URL = "https://github.com/omnilertlab/accessproof-woo";

// CPU/memory bounds. Analysed HTML is hard-capped; larger pages are
// truncated to this prefix and the truncation is disclosed in coverage.
export const MAX_HTML_BYTES = 256 * 1024;
const FETCH_DEADLINE_MS = 8_000; // whole fetch: redirects + body drip included
const MAX_REDIRECTS = 3;
const SCAN_CACHE_TTL_S = 900;
const SCAN_FAILURE_CACHE_TTL_S = 60;
const SCAN_RATE_LIMIT = 10; // per IP per hour
const SCAN_HOST_RATE_LIMIT = 15; // per target host per hour (cache hits exempt)
const LICENSE_RATE_LIMIT = 20; // per IP per hour, and per key hash per hour
const TIER_SITE_CAPS = { store: 1, agency: 5 };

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
  // Throws on malformed input — callers that accept external secrets must catch.
  const bin = atob(String(b64).replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
function bytesToB64(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
function bytesToB64Url(bytes) {
  return bytesToB64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}
function randomToken() {
  return bytesToB64Url(crypto.getRandomValues(new Uint8Array(32)));
}

async function hmacBytes(secretBytes, message) {
  const key = await crypto.subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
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
  // IPv4 tail, e.g. ::ffff:127.0.0.1 — check the embedded address, then
  // normalise the tail to hex groups so prefix checks below still run.
  const tail = h.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (tail) {
    const v4 = parseIPv4(tail[1]);
    if (!v4) return true;
    if (isPrivateOrReservedIPv4(v4)) return true;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    h = h.slice(0, -tail[1].length) + hi + ":" + lo;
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
  const g = groups.map((x) => (/^[0-9a-f]{1,4}$/.test(x) ? parseInt(x, 16) : NaN));
  if (g.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return true;
  const embeddedV4 = [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255];
  if (g.every((n) => n === 0)) return true;                        // :: unspecified
  if (g.slice(0, 7).every((n) => n === 0) && g[7] === 1) return true; // ::1 loopback
  if (g[0] >= 0xfe80 && g[0] <= 0xfebf) return true;               // fe80::/10 link-local
  if ((g[0] & 0xfe00) === 0xfc00) return true;                     // fc00::/7 unique-local
  if ((g[0] & 0xff00) === 0xff00) return true;                     // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;             // documentation
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // 100::/64 discard
  if (g[0] === 0x2001 && g[1] === 0x0002) return true;             // 2001:2::/48 benchmarking
  // Transition / translation prefixes that embed an IPv4 target. Blocked
  // wholesale (not only private embeddings): a public store page is never
  // legitimately served from NAT64/6to4/Teredo/SIIT space, and the embedded
  // target cannot be trusted to stay public through translation.
  if (g[0] === 0x0064 && g[1] === 0xff9b) return true;             // 64:ff9b::/96 NAT64 + 64:ff9b:1::/48 local-use NAT64
  if (g[0] === 0x2002) return true;                                // 2002::/16 6to4 (embeds IPv4 in bits 16-48)
  if (g[0] === 0x2001 && g[1] === 0x0000) return true;             // 2001::/32 Teredo
  if (g.slice(0, 4).every((n) => n === 0) && g[4] === 0xffff && g[5] === 0) return true; // ::ffff:0:0/96 SIIT
  if (g.slice(0, 5).every((n) => n === 0) && g[5] === 0xffff) {   // ::ffff:a.b.c.d mapped
    return isPrivateOrReservedIPv4(embeddedV4);
  }
  if (g.slice(0, 6).every((n) => n === 0)) {                       // ::a.b.c.d IPv4-compatible (deprecated)
    return isPrivateOrReservedIPv4(embeddedV4);
  }
  return false;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost", "metadata.google.internal", "metadata", "instance-data",
  "instance-data-compute", "metadata.azure.internal",
]);
// Wildcard-DNS services that resolve an embedded IP from the hostname
// (127.0.0.1.nip.io -> 127.0.0.1). Blocked by suffix outright.
const WILDCARD_DNS_SUFFIXES = [
  ".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me",
  ".traefik.me", ".vcap.me", ".fuf.me",
];

function hostnameEmbedsPrivateIPv4(host) {
  const labels = host.split(".");
  // Dotted form anywhere in the name: a.b.c.d.example.com
  for (let i = 0; i + 3 < labels.length; i++) {
    const quad = labels.slice(i, i + 4);
    if (quad.every((p) => /^\d{1,3}$/.test(p))) {
      const v4 = parseIPv4(quad.join("."));
      if (v4 && isPrivateOrReservedIPv4(v4)) return true;
    }
  }
  // Dashed form: 127-0-0-1.example.com
  for (const label of labels) {
    const m = label.match(/^(\d{1,3})-(\d{1,3})-(\d{1,3})-(\d{1,3})$/);
    if (m) {
      const v4 = parseIPv4(m.slice(1).join("."));
      if (v4 && isPrivateOrReservedIPv4(v4)) return true;
    }
  }
  return false;
}

/**
 * Validate a user-supplied URL for server-side fetching.
 * Returns { ok:true, url } or { ok:false, error }.
 *
 * Residual limit (documented in README): Workers fetch resolves DNS
 * itself and offers no way to pin the resolved address, so a hostname
 * whose DNS answer is a private address (rebinding / attacker-controlled
 * zone) cannot be fully excluded here. Literal, encoded, transition-
 * prefix and known wildcard-DNS forms are blocked; Cloudflare egress
 * rules are the backstop for the rest.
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
      host.endsWith(".local") || host.endsWith(".internal") || host.endsWith(".home.arpa") ||
      WILDCARD_DNS_SUFFIXES.some((s) => host.endsWith(s) || host === s.slice(1))) {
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
    } else if (hostnameEmbedsPrivateIPv4(host)) {
      return { ok: false, error: "host_not_allowed" };
    }
  }
  u.hash = "";
  return { ok: true, url: u };
}

/* ---------------- deterministic HTML checks (linear-time) ----------------
 * The analyser is a single-pass tag scanner over at most MAX_HTML_BYTES.
 * No regex ever runs over unbounded inner content: tag attribute strings
 * are length-capped, inner text is sliced before stripping, and element
 * counts processed per check are capped. Adversarial unclosed markup
 * therefore costs O(n), not the seconds the old backtracking regexes took.
 */

const MAX_TAGS = 20000;
const MAX_ATTRS_LEN = 8192;
const SAMPLE_CAPS = { anchors: 2000, images: 2000, headings: 1000, fields: 1000, labels: 1000 };

// Single-pass linear stripper. The previous version re-searched all six
// block openers from the current offset for every block found, which is
// O(n^2) on pages with many small blocks (20k comments took ~9.6 s).
// Here the scan only ever moves forward: indexOf("<") advances through
// the document once, opener checks are constant work at each "<", and
// the close search scans each removed block's content once. Total O(n).
const NOISE_BLOCKS = [
  ["<!--", "-->"], ["<script", "</script"], ["<style", "</style"],
  ["<noscript", "</noscript"], ["<template", "</template"], ["<svg", "</svg"],
];
function stripNoise(html) {
  const lower = html.toLowerCase();
  const parts = [];
  let segStart = 0; // start of the not-yet-copied kept segment
  let i = 0;        // scan cursor, only moves forward
  while (i < html.length) {
    const lt = lower.indexOf("<", i);
    if (lt === -1) break;
    let block = null;
    for (const [open, close] of NOISE_BLOCKS) {
      if (!lower.startsWith(open, lt)) continue;
      // Require a tag boundary so "<scripts>" is not treated as <script>.
      const after = lower[lt + open.length];
      if (open !== "<!--" && after && !/[\s>/]/.test(after)) continue;
      block = [open, close];
      break;
    }
    if (!block) { i = lt + 1; continue; }
    parts.push(html.slice(segStart, lt), " ");
    const closeIdx = lower.indexOf(block[1], lt + block[0].length);
    if (closeIdx === -1) { segStart = html.length; i = html.length; break; } // unclosed: drop rest
    const gt = html.indexOf(">", closeIdx);
    i = gt === -1 ? html.length : gt + 1;
    segStart = i;
  }
  if (segStart < html.length) parts.push(html.slice(segStart));
  return parts.join("");
}
function attr(attrs, name) {
  // (^|\s) anchor so data-alt does not match alt, aria-label not label.
  const m = attrs.match(new RegExp("(?:^|\\s)" + name + "\\s*=\\s*(?:\"([^\"]*)\"|'([^']*)'|([^\\s>]+))", "i"));
  return m ? (m[1] ?? m[2] ?? m[3] ?? "") : null;
}

function decodeEntities(s) {
  return String(s)
    .replace(/&#x([0-9a-f]{1,6});/gi, (_, h) => {
      const n = parseInt(h, 16);
      return n <= 0x10ffff ? String.fromCodePoint(n) : "�";
    })
    .replace(/&#(\d{1,7});/g, (_, d) => {
      const n = Number(d);
      return n <= 0x10ffff ? String.fromCodePoint(n) : "�";
    })
    .replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&nbsp;/g, " ");
}

function textOf(fragment) {
  return decodeEntities(String(fragment).slice(0, 4000).replace(/<[^>]*>/g, " "))
    .replace(/\s+/g, " ").trim();
}

// Single-pass tag scanner. Yields {name, attrs, index, end} for opening
// tags (end = index just past '>'). Closing tags are skipped; callers
// locate inner content with indexOf on the lowercased doc.
function scanTags(doc, lower) {
  const tags = [];
  let i = 0;
  while (i < doc.length && tags.length < MAX_TAGS) {
    const lt = doc.indexOf("<", i);
    if (lt === -1) break;
    const gt = doc.indexOf(">", lt + 1);
    if (gt === -1) break;
    if (gt - lt > MAX_ATTRS_LEN) { i = lt + 1; continue; } // not a real tag
    const inner = doc.slice(lt + 1, gt);
    const m = inner.match(/^([a-z][a-z0-9-]*)([\s\S]*)$/i);
    if (m) {
      tags.push({ name: m[1].toLowerCase(), attrs: m[2], index: lt, end: gt + 1 });
    }
    i = gt + 1;
  }
  return tags;
}

// Inner HTML of an element whose opening tag ends at `from`. The closing
// tag search is window-bounded: an unbounded indexOf per element is
// quadratic on pages full of unclosed anchors/labels. Elements whose
// content runs past the window yield their first window of content and
// no closeIndex (label-span detection then just misses that label).
const INNER_WINDOW = 4096;
function innerHtml(doc, lower, name, from) {
  const windowEnd = Math.min(doc.length, from + INNER_WINDOW);
  const rel = lower.slice(from, windowEnd).indexOf("</" + name);
  if (rel === -1) {
    // No closing tag in window: treat as unclosed, never borrow the
    // following content as this element's text.
    return { html: "", closeIndex: -1 };
  }
  const close = from + rel;
  return { html: doc.slice(from, Math.min(close, from + 8000)), closeIndex: close };
}

const FILENAME_ALT_RE = /^[\w\- ]+\.(jpe?g|png|gif|webp|avif|svg)$/i;
const GENERIC_ALT_RE = /^(image|img|photo|picture|product|thumbnail|banner|icon|logo|untitled|dsc[_-]?\d+|img[_-]?\d+|screenshot.*)$/i;

const STATEMENT_WORD = "(?:statement|declaration|policy|erklärung|erklarung|verklaring|déclaration|declaración|declaracion)";
const STATEMENT_PHRASE_RE = new RegExp(
  "(?:accessibility|barrierefreiheit|accessibilité|accessibilite|accesibilidad|toegankelijkheid|tillgänglighet|tillganglighet)" +
  "\\s*[-–—:]?\\s*" + STATEMENT_WORD +
  "|barrierefreiheitserklärung|erklärung zur barrierefreiheit", "i");
const STATEMENT_EXACT_LABELS = new Set([
  "accessibility", "barrierefreiheit", "accessibilité", "accessibilite",
  "accesibilidad", "toegankelijkheid", "tillgänglighet", "tillganglighet",
]);
const STATEMENT_PATH_RE = /^(accessibility|barrierefreiheit|accessibilite|accessibilité|accesibilidad|toegankelijkheid|tillganglighet|tillgänglighet)([-_](statement|declaration|policy|erklarung|erklärung|verklaring|declaracion|declaración))?(\.html?|\.php)?$/i;
const STATEMENT_PATH_WORD_RE = /(statement|declaration|policy|erklarung|erklärung|verklaring)/i;
const BLOG_SEGMENTS = new Set(["blog", "news", "article", "articles", "press", "stories", "journal"]);

// A statement link must point at a statement-like path, not merely be
// labelled like one: "Accessibility statement" -> /sale fails, as do
// /blog/accessibility and /accessibility-widget. The target path must
// contain an accessibility/statement segment (or a recognised
// equivalent: barrierefreiheit, accessibilite, accesibilidad, ...).
// /accessibility-statement, /pages/accessibility and
// /accessibility/statement pass.
function isStatementLink(href, label, pageUrl) {
  const text = (label || "").trim().toLowerCase();
  const phrase = STATEMENT_PHRASE_RE.test(text);
  const exact = STATEMENT_EXACT_LABELS.has(text);
  if (!href || href.startsWith("#") || /^(mailto|tel|javascript):/i.test(href)) return false;
  let path = "";
  try {
    path = new URL(href, pageUrl || "https://example.invalid/").pathname.toLowerCase();
  } catch { return false; }
  const segments = path.split("/").filter(Boolean).map((seg) => {
    try { return decodeURIComponent(seg); } catch { return seg; }
  });
  if (segments.length === 0) return false;
  const bloggy = segments.some((seg) => BLOG_SEGMENTS.has(seg) || /^\d{4}$/.test(seg));
  const pathMatch = segments.some((seg) => STATEMENT_PATH_RE.test(seg));
  const pathHasStatementWord = segments.some((seg) =>
    STATEMENT_PATH_RE.test(seg) && STATEMENT_PATH_WORD_RE.test(seg));
  // A bare "statement"/"declaration" segment only counts alongside an
  // accessibility segment (/accessibility/statement), never alone
  // (/legal/statement could be anything).
  const bareStatementSeg = segments.some((seg) =>
    /^(statement|declaration|policy)(\.html?|\.php)?$/i.test(seg));
  const pathOk = pathMatch || (bareStatementSeg && pathMatch);
  if (!pathOk) return false;
  if (bloggy) return pathHasStatementWord && (phrase || exact);
  return pathMatch && (phrase || exact || pathHasStatementWord ||
    segments.some((seg) => STATEMENT_EXACT_LABELS.has(seg.replace(/\.(html?|php)$/i, ""))));
}

/**
 * Pure, deterministic analysis of one HTML document.
 * Score is renormalised over sampled checks but capped when alt text or
 * form labels could not be sampled, so an unsampled page cannot mint
 * 100/100. Coverage is reported alongside the score, always.
 */
export function analyzeHtml(html, pageUrl = "", opts = {}) {
  const raw = String(html ?? "");
  const truncated = Boolean(opts.truncated) || raw.length > MAX_HTML_BYTES;
  const doc = stripNoise(raw.slice(0, MAX_HTML_BYTES));
  const lower = doc.toLowerCase();
  const tags = scanTags(doc, lower);
  const findings = [];
  const add = (id, label, status, detail, weight, earned) =>
    findings.push({ id, label, status, detail, weight, earned: Math.round(earned * 10) / 10 });

  // id -> accessible text (for aria-labelledby resolution)
  const idText = new Map();
  for (const t of tags) {
    if (idText.size >= 4000) break;
    const id = attr(t.attrs, "id");
    if (!id || idText.has(id)) continue;
    const aria = (attr(t.attrs, "aria-label") || "").trim();
    if (aria) { idText.set(id, aria); continue; }
    const nextLt = doc.indexOf("<", t.end);
    const text = textOf(doc.slice(t.end, nextLt === -1 ? t.end + 500 : Math.min(nextLt, t.end + 500)));
    idText.set(id, text);
  }

  // Accessibility statement link
  const anchorTags = tags.filter((t) => t.name === "a");
  let statementHref = null;
  for (const t of anchorTags.slice(0, SAMPLE_CAPS.anchors)) {
    const href = attr(t.attrs, "href") || "";
    const { html: inner } = innerHtml(doc, lower, "a", t.end);
    const label = textOf(inner) + " " + (attr(t.attrs, "aria-label") || "");
    if (isStatementLink(href, label, pageUrl)) { statementHref = href; break; }
  }
  if (statementHref !== null) {
    add("statement", "Accessibility statement link", "pass",
      "A statement link was detected on this page (" + statementHref.slice(0, 120) + "). Its content was not assessed.", 20, 20);
  } else {
    add("statement", "Accessibility statement link", "fail",
      "No accessibility statement link was detected on this page. Blog or news mentions of accessibility do not count; it may exist on another page or under a different label.", 20, 0);
  }

  // Image alt coverage. Empty alt counts as missing unless the image is
  // explicitly marked decorative (role="presentation"/"none" or
  // aria-hidden="true"). Duplicated descriptive alt is penalised: only
  // the first use of each alt text earns credit. Near-duplicates that
  // differ only by a trailing number ("Red widget 0".."Red widget 49",
  // "Red widget #3", "Red widget (2)") count as duplicates of the same
  // text. If every sampled image is marked decorative, descriptive alt
  // was never sampled: the check is reported as info/unsampled (weight
  // 0, coverage drops, score capped) instead of a free pass.
  const imgTags = tags.filter((t) => t.name === "img");
  const sampledImgs = imgTags.slice(0, SAMPLE_CAPS.images);
  let missingAlt = 0, emptyAlt = 0, decorativeAlt = 0, weakAlt = 0, goodAlt = 0;
  const altCounts = new Map();
  for (const t of sampledImgs) {
    const alt = attr(t.attrs, "alt");
    const role = (attr(t.attrs, "role") || "").trim().toLowerCase();
    const hidden = (attr(t.attrs, "aria-hidden") || "").trim().toLowerCase() === "true";
    if (alt === null) { missingAlt++; continue; }
    const trimmed = alt.trim();
    if (trimmed === "") {
      if (role === "presentation" || role === "none" || hidden) decorativeAlt++;
      else emptyAlt++;
    } else if (trimmed.length < 3 || FILENAME_ALT_RE.test(trimmed) || GENERIC_ALT_RE.test(trimmed)) {
      weakAlt++;
    } else {
      goodAlt++;
      const norm = trimmed.toLowerCase().replace(/\s+/g, " ")
        .replace(/[\s\-_#]*\(?\d+\)?\s*$/, "").trim();
      altCounts.set(norm, (altCounts.get(norm) || 0) + 1);
    }
  }
  let duplicateExcess = 0, duplicateGroups = 0;
  for (const n of altCounts.values()) {
    if (n > 1) { duplicateGroups++; duplicateExcess += n - 1; }
  }
  const allDecorative = sampledImgs.length > 0 && decorativeAlt === sampledImgs.length;
  if (sampledImgs.length === 0) {
    add("alt", "Image alt text", "info", "No <img> elements were detected on this page, so alt coverage could not be sampled.", 0, 0);
  } else if (allDecorative) {
    add("alt", "Image alt text", "info",
      sampledImgs.length + " images sampled, all empty and marked decorative. " +
      "Descriptive alt text could not be sampled, so this check is treated as " +
      "unsampled: coverage is reduced and the score is capped. Whether every " +
      "image is genuinely decorative needs human review.", 0, 0);
  } else {
    const usable = (goodAlt - duplicateExcess) + decorativeAlt;
    const ratio = usable / sampledImgs.length;
    const status = ratio === 1 ? "pass" : ratio >= 0.8 ? "warn" : "fail";
    add("alt", "Image alt text", status,
      sampledImgs.length + " images sampled" +
      (imgTags.length > sampledImgs.length ? " (of " + imgTags.length + " detected)" : "") + ": " +
      goodAlt + " with descriptive alt" +
      (duplicateExcess ? ", " + duplicateExcess + " of those duplicate or near-duplicate another image's alt (suffix-numbered variants count as duplicates; " + duplicateGroups + " duplicated text(s))" : "") +
      ", " + decorativeAlt + " empty and marked decorative, " + emptyAlt +
      " empty without a decorative marker (counted as missing), " + weakAlt +
      " filename/generic alt, " + missingAlt + " with no alt attribute.",
      30, 30 * ratio);
  }

  // Heading order
  const headingTags = tags.filter((t) => /^h[1-6]$/.test(t.name)).slice(0, SAMPLE_CAPS.headings);
  const headings = headingTags.map((t) => ({
    level: Number(t.name[1]),
    text: textOf(innerHtml(doc, lower, t.name, t.end).html),
  }));
  const h1s = headings.filter((h) => h.level === 1).length;
  let skips = 0;
  for (let i = 1; i < headings.length; i++) {
    if (headings[i].level > headings[i - 1].level + 1) skips++;
  }
  const emptyHeadings = headings.filter((h) => !h.text).length;
  if (headings.length === 0) {
    add("headings", "Heading structure", "fail", "No headings were detected on this page.", 10, 0);
  } else {
    let earned = 10;
    if (h1s === 0) earned -= 4; else if (h1s > 1) earned -= 2;
    earned -= Math.min(4, skips * 2);
    earned -= Math.min(2, emptyHeadings);
    add("headings", "Heading structure", earned >= 9 ? "pass" : earned >= 6 ? "warn" : "fail",
      headings.length + " headings detected, " + h1s + " × H1, " + skips + " skipped level(s), " + emptyHeadings + " empty heading(s).",
      10, Math.max(0, earned));
  }

  // Form label basics. A title attribute alone is NOT a label, and
  // aria-labelledby only counts when every referenced id exists and has
  // text. Placeholder-only is reported separately.
  const labelTags = tags.filter((t) => t.name === "label").slice(0, SAMPLE_CAPS.labels);
  const labelFors = new Set(labelTags.map((t) => attr(t.attrs, "for")).filter(Boolean));
  const labelSpans = [];
  for (const t of labelTags) {
    const { closeIndex } = innerHtml(doc, lower, "label", t.end);
    if (closeIndex !== -1) labelSpans.push([t.index, closeIndex]);
  }
  const fieldTags = tags.filter((t) => {
    if (!["input", "select", "textarea"].includes(t.name)) return false;
    if (t.name !== "input") return true;
    const type = (attr(t.attrs, "type") || "text").toLowerCase();
    return !["hidden", "submit", "button", "reset", "image"].includes(type);
  }).slice(0, SAMPLE_CAPS.fields);
  let labelled = 0, placeholderOnly = 0, titleOnly = 0, danglingRefs = 0;
  for (const t of fieldTags) {
    const id = attr(t.attrs, "id");
    const wrapped = labelSpans.some(([a, b]) => t.index > a && t.index < b);
    const ariaLabel = (attr(t.attrs, "aria-label") || "").trim();
    const labelledBy = (attr(t.attrs, "aria-labelledby") || "").trim();
    let labelledByOk = false;
    if (labelledBy) {
      const ids = labelledBy.split(/\s+/);
      labelledByOk = ids.every((x) => idText.has(x)) &&
        ids.map((x) => idText.get(x)).join(" ").trim() !== "";
      if (!labelledByOk) danglingRefs++;
    }
    const hasLabel = wrapped || (id && labelFors.has(id)) || ariaLabel !== "" || labelledByOk;
    if (hasLabel) labelled++;
    else if ((attr(t.attrs, "placeholder") || "").trim() !== "") placeholderOnly++;
    else if ((attr(t.attrs, "title") || "").trim() !== "") titleOnly++;
  }
  if (fieldTags.length === 0) {
    add("labels", "Form labels", "info", "No form fields were detected on this page, so labelling could not be sampled. Checkout fields usually live on a separate page.", 0, 0);
  } else {
    const ratio = labelled / fieldTags.length;
    add("labels", "Form labels", ratio === 1 ? "pass" : ratio >= 0.7 ? "warn" : "fail",
      fieldTags.length + " form field(s) sampled: " + labelled + " with a detected label or accessible name, " +
      placeholderOnly + " relying on placeholder text only, " + titleOnly +
      " relying on a title attribute only (not a label)" +
      (danglingRefs ? ", " + danglingRefs + " with aria-labelledby pointing at missing or empty elements" : "") +
      ", " + (fieldTags.length - labelled - placeholderOnly - titleOnly) + " with none detected.",
      25, 25 * ratio);
  }

  // html lang
  const htmlTag = tags.find((t) => t.name === "html");
  const lang = htmlTag ? attr(htmlTag.attrs, "lang") : null;
  if (lang && /^[a-z]{2,3}(-[a-z0-9]{2,8})*$/i.test(lang.trim())) {
    add("lang", "Page language", "pass", 'html lang="' + lang.trim() + '" was detected.', 5, 5);
  } else if (lang) {
    add("lang", "Page language", "warn", 'html lang="' + lang.slice(0, 30) + '" was detected but does not look like a standard language tag.', 5, 2.5);
  } else {
    add("lang", "Page language", "fail", "No html lang attribute was detected. Screen readers use it to pick pronunciation rules.", 5, 0);
  }

  // Title + meta
  const titleTag = tags.find((t) => t.name === "title");
  const title = titleTag ? textOf(innerHtml(doc, lower, "title", titleTag.end).html) : "";
  const metas = tags.filter((t) => t.name === "meta");
  const metaDesc = metas.find((t) => (attr(t.attrs, "name") || "").toLowerCase() === "description");
  const metaViewport = metas.find((t) => (attr(t.attrs, "name") || "").toLowerCase() === "viewport");
  let metaEarned = 0;
  if (title.length >= 10) metaEarned += 5; else if (title.length > 0) metaEarned += 2.5;
  if (metaDesc && (attr(metaDesc.attrs, "content") || "").trim().length >= 30) metaEarned += 2.5;
  else if (metaDesc) metaEarned += 1;
  if (metaViewport) metaEarned += 2.5;
  add("meta", "Title & meta basics", metaEarned >= 8.5 ? "pass" : metaEarned >= 5 ? "warn" : "fail",
    (title ? 'Title detected ("' + title.slice(0, 80) + '"). ' : "No title was detected. ") +
    (metaDesc ? "Meta description detected. " : "No meta description was detected. ") +
    (metaViewport ? "Viewport meta detected." : "No viewport meta was detected."),
    10, metaEarned);

  const available = findings.reduce((s, f) => s + f.weight, 0);
  const earnedTotal = findings.reduce((s, f) => s + f.earned, 0);
  const altSampled = sampledImgs.length > 0 && !allDecorative;
  const labelsSampled = fieldTags.length > 0;
  // Renormalisation cap: unsampled alt/labels can never mint a perfect
  // score. Each unsampled major check caps the score by 10 points.
  const scoreCap = 100 - (altSampled ? 0 : 10) - (labelsSampled ? 0 : 10);
  const renormalised = available > 0 ? Math.round((earnedTotal / available) * 100) : 0;
  const score = Math.min(renormalised, scoreCap);

  const limitations = [
    "One page was fetched as static HTML. JavaScript-rendered content, other pages (including checkout), keyboard flow, focus order, colour contrast and screen-reader behaviour were not assessed.",
    "Findings describe what was detected or not detected in the scanned page. They are a technical baseline signal, not a legal determination.",
    "Empty alt attributes count as missing unless marked decorative with role=\"presentation\" or aria-hidden; whether decorative marking is correct needs human review.",
  ];
  if (!labelsSampled) {
    limitations.push("No form fields were sampled on this page, so checkout labelling was not assessed and the score is capped at " + scoreCap + ".");
  }
  if (!altSampled && sampledImgs.length === 0) {
    limitations.push("No images were sampled on this page, so alt-text coverage was not assessed and the score is capped at " + scoreCap + ".");
  }
  if (allDecorative) {
    limitations.push("Every sampled image was marked decorative, so descriptive alt text was not assessed; the alt check is treated as unsampled and the score is capped at " + scoreCap + ".");
  }
  if (truncated) {
    limitations.push("The page HTML exceeded " + Math.round(MAX_HTML_BYTES / 1024) + " KB; only the first part was analysed, so later content was not assessed.");
  }

  return {
    score,
    url: pageUrl,
    findings,
    coverage: {
      pages_scanned: 1,
      images_sampled: sampledImgs.length,
      images_detected: imgTags.length,
      images_all_decorative: allDecorative,
      headings_sampled: headings.length,
      form_fields_sampled: fieldTags.length,
      links_sampled: Math.min(anchorTags.length, SAMPLE_CAPS.anchors),
      checks_weight_sampled: available,
      checks_weight_total: 100,
      coverage_percent: available,
      score_cap: scoreCap,
      score_capped: renormalised > scoreCap,
      html_truncated: truncated,
    },
    limitations,
    disclaimer: "Continuous technical baseline monitoring. Not legal advice or a legal audit.",
  };
}

/* ---------------- guarded fetch (one deadline for everything) ---------------- */

async function fetchHtmlGuarded(startUrl) {
  const deadline = Date.now() + FETCH_DEADLINE_MS;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), FETCH_DEADLINE_MS);
  const remaining = () => deadline - Date.now();
  let current = startUrl;
  try {
    for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
      if (remaining() <= 0) return { ok: false, error: "fetch_timeout" };
      let res;
      try {
        res = await fetch(current.toString(), {
          method: "GET",
          redirect: "manual",
          signal: ctrl.signal,
          headers: { "User-Agent": UA, Accept: "text/html,application/xhtml+xml" },
        });
      } catch (e) {
        return { ok: false, error: (e && e.name === "AbortError") || remaining() <= 0 ? "fetch_timeout" : "fetch_failed" };
      }
      if ([301, 302, 303, 307, 308].includes(res.status)) {
        const loc = res.headers.get("location");
        try { if (res.body) await res.body.cancel(); } catch {}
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
      // Stream at most MAX_HTML_BYTES under the same deadline, so a
      // slow-drip body cannot hold the invocation past FETCH_DEADLINE_MS
      // and a huge page is truncated (disclosed), not fatal.
      const reader = res.body && res.body.getReader ? res.body.getReader() : null;
      if (!reader) {
        let raceTimer;
        const text = await Promise.race([
          res.text(),
          new Promise((_, reject) => { raceTimer = setTimeout(() => reject(new Error("deadline")), Math.max(1, remaining())); }),
        ]).catch(() => null).finally(() => clearTimeout(raceTimer));
        if (text === null) return { ok: false, error: "fetch_timeout" };
        return {
          ok: true,
          html: text.slice(0, MAX_HTML_BYTES),
          truncated: text.length > MAX_HTML_BYTES,
          finalUrl: current.toString(),
        };
      }
      const chunks = [];
      let total = 0, truncated = false;
      for (;;) {
        if (remaining() <= 0) {
          try { await reader.cancel(); } catch {}
          return { ok: false, error: "fetch_timeout" };
        }
        let chunk;
        let raceTimer;
        try {
          chunk = await Promise.race([
            reader.read(),
            new Promise((_, reject) => { raceTimer = setTimeout(() => reject(new Error("deadline")), Math.max(1, remaining())); }),
          ]);
        } catch {
          try { await reader.cancel(); } catch {}
          return { ok: false, error: "fetch_timeout" };
        }
        clearTimeout(raceTimer);
        if (chunk.done) break;
        const value = chunk.value;
        if (total + value.byteLength > MAX_HTML_BYTES) {
          chunks.push(value.slice(0, MAX_HTML_BYTES - total));
          total = MAX_HTML_BYTES;
          truncated = true;
          try { await reader.cancel(); } catch {}
          break;
        }
        chunks.push(value);
        total += value.byteLength;
      }
      const buf = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
      return {
        ok: true,
        html: new TextDecoder("utf-8", { fatal: false }).decode(buf),
        truncated,
        finalUrl: current.toString(),
      };
    }
    return { ok: false, error: "too_many_redirects" };
  } finally {
    clearTimeout(timer);
  }
}

/* ---------------- schema migration (degrade gracefully) ----------------
 * Round-2 columns are added with idempotent ALTERs the first time a
 * request touches D1 in an isolate. Duplicate-column errors are ignored;
 * any other failure leaves the old schema in place and callers wrap
 * optional-column reads/writes in try/catch, so the Worker keeps working
 * before the parent applies schema.sql to an existing database.
 */
const MIGRATION_COLUMNS = [
  ["licenses", "polar_license_id", "TEXT"],
  ["licenses", "customer_id", "TEXT"],
  ["licenses", "customer_email", "TEXT"],
  ["licenses", "subscription_id", "TEXT"],
  ["licenses", "license_status", "TEXT"],
  ["licenses", "last_validated_at", "TEXT"],
  ["licenses", "deactivated_at", "TEXT"],
  ["licenses", "deactivation_reason", "TEXT"],
  ["sites", "admin_email", "TEXT"],
  ["sites", "drift_alert", "INTEGER NOT NULL DEFAULT 0"],
  ["sites", "drift_message", "TEXT"],
  ["sites", "drift_at", "TEXT"],
  ["sites", "deactivated_at", "TEXT"],
  ["sites", "deactivation_reason", "TEXT"],
];
const schemaReadyFor = new WeakSet();
async function ensureSchema(env) {
  if (!env || !env.DB) return false;
  if (schemaReadyFor.has(env.DB)) return true;
  try {
    await env.DB.prepare(
      "CREATE TABLE IF NOT EXISTS rate_counters (" +
      "counter_key TEXT PRIMARY KEY, bucket TEXT NOT NULL, " +
      "count INTEGER NOT NULL DEFAULT 0, window_end INTEGER NOT NULL)"
    ).bind().run();
    for (const [table, column, type] of MIGRATION_COLUMNS) {
      try {
        await env.DB.prepare(
          "ALTER TABLE " + table + " ADD COLUMN " + column + " " + type
        ).bind().run();
      } catch { /* duplicate column / old DB: degrade gracefully */ }
    }
    schemaReadyFor.add(env.DB);
    return true;
  } catch {
    return false;
  }
}

/* ---------------- rate limiting + scan cache (0 KV) ----------------
 * When D1 is bound, counters live in D1 (rate_counters) with an atomic
 * INSERT .. ON CONFLICT increment, so limits hold across colos and IP
 * rotation within a bucket identity. Without D1 (or if D1 errors) the
 * Cache API counter is the fallback, backed by an in-isolate memory
 * counter. 0 KV writes either way.
 */

function cacheAvailable() {
  return typeof caches !== "undefined" && caches && caches.default;
}

const memoryCounters = new Map();
function memoryRateLimit(key, limit, windowSec) {
  const now = Date.now();
  if (memoryCounters.size > 5000) {
    for (const [k, v] of memoryCounters) if (v.expires < now) memoryCounters.delete(k);
  }
  const entry = memoryCounters.get(key);
  if (!entry || entry.expires < now) {
    memoryCounters.set(key, { count: 1, expires: now + windowSec * 1000 });
    return { allowed: 1 <= limit, remaining: Math.max(0, limit - 1) };
  }
  entry.count += 1;
  return { allowed: entry.count <= limit, remaining: Math.max(0, limit - entry.count) };
}

async function rateLimit(request, bucket, limit, opts = {}) {
  const windowSec = opts.windowSec || 3600;
  const identity = opts.identity ||
    (request && request.headers.get("cf-connecting-ip")) || "unknown";
  const windowKey = Math.floor(Date.now() / (windowSec * 1000));
  const id = (await sha256Hex(bucket + ":" + identity)).slice(0, 32);
  const memKey = bucket + "/" + id + "/" + windowKey;
  const env = opts.env || null;
  if (env && env.DB) {
    try {
      await ensureSchema(env);
      const row = await env.DB.prepare(
        "INSERT INTO rate_counters (counter_key, bucket, count, window_end) VALUES (?, ?, 1, ?) " +
        "ON CONFLICT(counter_key) DO UPDATE SET count = count + 1 RETURNING count"
      ).bind(memKey, bucket, (windowKey + 1) * windowSec).first();
      const count = row ? Number(row.count) : NaN;
      if (Number.isFinite(count)) {
        return { allowed: count <= limit, remaining: Math.max(0, limit - count), backend: "d1" };
      }
    } catch { /* fall through to Cache API / memory */ }
  }
  if (!cacheAvailable()) return memoryRateLimit(memKey, limit, windowSec);
  const key = new Request("https://ratelimit.accessproof.internal/" + memKey);
  try {
    let count = 0;
    const hit = await caches.default.match(key);
    if (hit) count = Number(await hit.text()) || 0;
    count += 1;
    await caches.default.put(key, new Response(String(count), {
      headers: { "Cache-Control": "public, max-age=" + windowSec },
    }));
    // Also bump the memory counter so a cache that silently drops writes
    // in this colo still limits repeat callers hitting the same isolate.
    const mem = memoryRateLimit(memKey, limit, windowSec);
    return {
      allowed: count <= limit && mem.allowed,
      remaining: Math.min(Math.max(0, limit - count), mem.remaining),
    };
  } catch {
    return memoryRateLimit(memKey, limit, windowSec);
  }
}

async function scanCacheGet(cacheKey) {
  if (!cacheAvailable()) return null;
  const id = await sha256Hex(cacheKey);
  try {
    const hit = await caches.default.match(new Request("https://scan.accessproof.internal/v2/" + id));
    if (hit) return await hit.json();
  } catch {}
  return null;
}
async function scanCachePut(cacheKey, payload, ttlS = SCAN_CACHE_TTL_S) {
  if (!cacheAvailable()) return;
  const id = await sha256Hex(cacheKey);
  try {
    await caches.default.put(
      new Request("https://scan.accessproof.internal/v2/" + id),
      new Response(JSON.stringify(payload), {
        headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=" + ttlS },
      }));
  } catch {}
}

/* ---------------- Polar webhook verification ----------------
 * Standard Webhooks only: webhook-id + webhook-timestamp (5-minute
 * window, enforced) + webhook-signature "v1,<base64 HMAC>" over
 * "<id>.<timestamp>.<body>", secret "whsec_<base64>". The previous plain
 * HMAC-of-body fallback was removed: it had no timestamp, so a captured
 * signature replayed forever. Malformed secrets fail closed (401),
 * never throw.
 */
export async function verifyPolarSignature({ secret, headers, rawBody, nowSeconds }) {
  try {
    if (!secret || typeof secret !== "string" || !secret.startsWith("whsec_")) return false;
    let secretBytes;
    try { secretBytes = b64ToBytes(secret.slice("whsec_".length)); } catch { return false; }
    if (secretBytes.length < 8) return false;
    const get = (n) => (typeof headers.get === "function" ? headers.get(n) : headers[n]) || "";
    const id = get("webhook-id");
    const ts = get("webhook-timestamp");
    const sigHeader = get("webhook-signature");
    if (!id || !ts || !sigHeader) return false;
    const tsNum = Number(ts);
    const now = nowSeconds ?? Math.floor(Date.now() / 1000);
    if (!Number.isFinite(tsNum) || Math.abs(now - tsNum) > 300) return false;
    const candidates = sigHeader.split(/\s+/)
      .filter((part) => part.startsWith("v1,"))
      .map((part) => part.slice(3))
      .filter(Boolean);
    if (candidates.length === 0) return false;
    const expected = bytesToB64(await hmacBytes(secretBytes, id + "." + ts + "." + rawBody));
    return candidates.some((c) => timingSafeEqual(c, expected));
  } catch {
    return false;
  }
}

// Idempotency: in-isolate set + Cache API (cross-isolate in a colo) +
// D1 webhook_events when bound (cross-colo). First writer wins.
const seenEventIds = new Set();
async function markEventSeen(env, eventId, type) {
  if (!eventId) return false;
  if (seenEventIds.has(eventId)) return true;
  seenEventIds.add(eventId);
  if (seenEventIds.size > 1000) seenEventIds.delete(seenEventIds.values().next().value);
  if (env && env.DB) {
    try {
      const res = await env.DB.prepare(
        "INSERT OR IGNORE INTO webhook_events (event_id, received_at, type) VALUES (?, ?, ?)"
      ).bind(eventId, new Date().toISOString(), type || "").run();
      const changes = res && res.meta ? res.meta.changes : null;
      if (changes === 0) return true;
      if (changes !== null) return false;
    } catch { /* fall through to cache */ }
  }
  if (cacheAvailable()) {
    const id = await sha256Hex("webhook:" + eventId);
    const key = new Request("https://webhook.accessproof.internal/" + id);
    try {
      const hit = await caches.default.match(key);
      if (hit) return true;
      await caches.default.put(key, new Response("1", {
        headers: { "Cache-Control": "public, max-age=604800" },
      }));
    } catch {}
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

/* ---------------- signed badge ----------------
 * /badge.svg only serves badges signed with env.BADGE_SECRET (HMAC over
 * score + date + host + coverage). Without the secret the route is 503;
 * an unsigned or tampered badge is 403. A forged score=100 cannot pass.
 */

function validBadgeParams(scoreRaw, dateRaw, hostRaw, covRaw) {
  const score = Number(scoreRaw);
  const cov = Number(covRaw);
  const date = String(dateRaw || "");
  const host = String(hostRaw || "").toLowerCase();
  if (!Number.isInteger(score) || score < 0 || score > 100) return null;
  if (!Number.isInteger(cov) || cov < 0 || cov > 100) return null;
  const dm = date.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!dm) return null;
  const d = new Date(Date.UTC(Number(dm[1]), Number(dm[2]) - 1, Number(dm[3])));
  if (d.getUTCFullYear() !== Number(dm[1]) || d.getUTCMonth() !== Number(dm[2]) - 1 ||
      d.getUTCDate() !== Number(dm[3])) return null;
  if (Number(dm[1]) < 2020 || d.getTime() > Date.now() + 86400_000) return null;
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host) || host.length > 253) return null;
  return { score, date, host, cov };
}

export async function signBadgeParams(env, { score, date, host, cov }) {
  if (!env || !env.BADGE_SECRET) return null;
  const payload = "v1." + score + "." + date + "." + host + "." + cov;
  return bytesToB64Url(await hmacBytes(enc.encode(env.BADGE_SECRET), payload));
}

// A signed badge carries the full score only when the scan actually
// sampled enough of the page: coverage >= 75% AND at least one image
// sampled. Below that bar the badge is still signed (so it cannot be
// forged) but shows a coverage-capped score — min(score, coverage) —
// so a thinly-sampled page cannot circulate a screenshot-ready 90/100.
async function signedBadge(env, result, finalUrl) {
  if (!env || !env.BADGE_SECRET) return null;
  let host = "";
  try { host = new URL(finalUrl).hostname.toLowerCase(); } catch { return null; }
  const date = new Date().toISOString().slice(0, 10);
  const cov = result.coverage ? result.coverage.coverage_percent : 0;
  const imagesSampled = result.coverage ? result.coverage.images_sampled : 0;
  const full = cov >= 75 && imagesSampled > 0;
  const badgeScore = full ? result.score : Math.min(result.score, cov);
  const sig = await signBadgeParams(env, { score: badgeScore, date, host, cov });
  if (!sig) return null;
  return {
    url: "/badge.svg?score=" + badgeScore + "&date=" + date +
      "&host=" + encodeURIComponent(host) + "&cov=" + cov + "&sig=" + sig,
    score: badgeScore,
    capped: !full && badgeScore < result.score,
    full_coverage: full,
  };
}

export function badgeSvg(scoreRaw, dateRaw, hostRaw = "", covRaw = 100) {
  let score = Number(scoreRaw);
  if (!Number.isFinite(score)) score = 0;
  score = Math.max(0, Math.min(100, Math.round(score)));
  const today = new Date().toISOString().slice(0, 10);
  const date = /^\d{4}-\d{2}-\d{2}$/.test(String(dateRaw || "")) ? String(dateRaw) : today;
  const host = String(hostRaw || "").slice(0, 32);
  const cov = Math.max(0, Math.min(100, Math.round(Number(covRaw) || 0)));
  const color = score >= 80 ? "#0F766E" : score >= 55 ? "#B45309" : "#B91C1C";
  const label = "AccessProof baseline";
  const value = score + "/100 · " + date + (host ? " · " + host : "") + (cov < 100 ? " · cov " + cov + "%" : "");
  const w1 = 148;
  const w2 = Math.max(118, Math.ceil(value.length * 6.6) + 18);
  const w = w1 + w2;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="28" role="img" aria-label="${escapeHtml(label + ": " + value)}">
<title>${escapeHtml(label + ": " + value)}</title>
<rect width="${w}" height="28" rx="6" fill="#0B0D12"/>
<rect x="${w1}" width="${w2}" height="28" rx="6" fill="${color}"/>
<rect x="${w1}" width="6" height="28" fill="${color}"/>
<path d="M14 5 L21 7.5 V13 C21 18 17.8 21.4 14 23 C10.2 21.4 7 18 7 13 V7.5 Z" fill="none" stroke="#FFFFFF" stroke-width="1.6"/>
<path d="M11 13.6 L13.2 15.8 L17.2 11.4" fill="none" stroke="#2DD4BF" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
<text x="27" y="18" font-family="Verdana,Geneva,sans-serif" font-size="11" fill="#FFFFFF">${label}</text>
<text x="${w1 + w2 / 2}" y="18" text-anchor="middle" font-family="Verdana,Geneva,sans-serif" font-size="11" font-weight="bold" fill="#FFFFFF">${escapeHtml(value)}</text>
</svg>`;
}

const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect width="48" height="48" rx="11" fill="#0B0D12"/><path d="M24 7 L37 12 V23 C37 32 31.5 38 24 40 C16.5 38 11 32 11 23 V12 Z" fill="none" stroke="#FFFFFF" stroke-width="3"/><path d="M17.5 24.5 L22 29 L31 19.5" fill="none" stroke="#2DD4BF" stroke-width="3.4" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

// 1200x630 share card served at /og.svg (og:image). Shield mark +
// wordmark only — no score, no claim a screenshot could over-read.
const OG_SVG = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-label="AccessProof for WooCommerce">
<rect width="1200" height="630" fill="#0B0D12"/>
<g transform="translate(90,165) scale(1.17)"><rect width="256" height="256" rx="57.6" fill="#12151C"/><path fill-rule="evenodd" fill="#FFFFFF" d="M56 168 L56 124 A72 72 0 0 1 200 124 L200 168 L172 208 L128 184 L84 208 Z M84 176 L84 124 A44 44 0 0 1 172 124 L172 176 L128 152 Z"/><path d="M105 133 L122 150 L153 110" fill="none" stroke="#2F7DFF" stroke-width="17" stroke-linecap="round" stroke-linejoin="round"/></g>
<text x="460" y="290" font-family="Verdana,Geneva,sans-serif" font-size="72" font-weight="bold" fill="#FFFFFF">AccessProof</text>
<text x="462" y="348" font-family="Verdana,Geneva,sans-serif" font-size="34" fill="#9AA3B2">for WooCommerce</text>
<text x="462" y="420" font-family="Verdana,Geneva,sans-serif" font-size="28" fill="#F4F2EC">Accessibility baseline evidence, with dates.</text>
<text x="462" y="466" font-family="Verdana,Geneva,sans-serif" font-size="22" fill="#9AA3B2">Continuous technical baseline monitoring. Not legal advice or a legal audit.</text>
</svg>`;

/* ---------------- landing + legal pages ---------------- */

const SHIELD_SVG = `<svg class="mark" viewBox="0 0 256 256" aria-hidden="true" focusable="false"><rect width="256" height="256" rx="57.6" fill="#0B0D12"/><path fill-rule="evenodd" fill="#FFFFFF" d="M56 168 L56 124 A72 72 0 0 1 200 124 L200 168 L172 208 L128 184 L84 208 Z M84 176 L84 124 A44 44 0 0 1 172 124 L172 176 L128 152 Z"/><path d="M105 133 L122 150 L153 110" fill="none" stroke="#2F7DFF" stroke-width="17" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

// Shared CSS. --accent is text/link colour; --btn is the filled-button
// background, chosen so white button text passes WCAG AA (>=4.5:1) in
// both modes (light #1D4ED8 ≈ 6.2:1, dark #2563EB ≈ 5.2:1).
function pageCss() {
  return `:root{--bg:#F7F5F0;--surface:#FFFFFF;--ink:#0B0D12;--muted:#4B5563;--line:#E2DED3;--accent:#1D4ED8;--btn:#1D4ED8;--btn-ink:#FFFFFF;--warn:#B45309;--fail:#B91C1C;--chip:#EFEBE0;--shadow:0 1px 2px rgba(11,13,18,.06),0 12px 32px -12px rgba(11,13,18,.18)}
@media(prefers-color-scheme:dark){:root{--bg:#0B0D12;--surface:#12151C;--ink:#F4F2EC;--muted:#9AA3B2;--line:#232936;--accent:#7FB0FF;--btn:#2563EB;--btn-ink:#FFFFFF;--warn:#F59E0B;--fail:#F87171;--chip:#1A1F29;--shadow:0 1px 2px rgba(0,0,0,.4),0 16px 40px -16px rgba(0,0,0,.7)}}
*{box-sizing:border-box}
html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-font-smoothing:antialiased;font-variant-numeric:tabular-nums}
a{color:var(--accent);text-underline-offset:3px}
:focus-visible{outline:3px solid var(--accent);outline-offset:2px;border-radius:4px}
.skip{position:absolute;left:-9999px;top:0;background:var(--btn);color:var(--btn-ink);padding:10px 16px;z-index:20;border-radius:0 0 10px 0}
.skip:focus{left:0}
.wrap{max-width:1060px;margin:0 auto;padding:0 20px}
header{position:sticky;top:0;z-index:10;background:color-mix(in srgb,var(--bg) 88%,transparent);backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
.nav{display:flex;align-items:center;gap:12px;padding:14px 0;flex-wrap:wrap}
.brand{display:flex;align-items:center;gap:10px;font-weight:750;letter-spacing:-.02em;color:var(--ink);text-decoration:none;font-size:18px}
.mark{width:30px;height:30px;flex:none}
.brand small{font-weight:550;color:var(--muted);letter-spacing:0}
.nav nav{margin-left:auto;display:flex;gap:20px;font-size:14.5px;flex-wrap:wrap}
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
button{font:inherit;font-weight:700;border:0;border-radius:12px;padding:14px 22px;background:var(--btn);color:var(--btn-ink);cursor:pointer;transition:transform .12s ease,filter .12s ease}
button:hover{filter:brightness(1.07)}
button:active{transform:translateY(1px) scale(.99)}
button[disabled]{opacity:.55;cursor:wait}
.hint{font-size:13.5px;color:var(--muted);margin:10px 0 0;overflow-wrap:anywhere}
@media(max-width:560px){.grader .row{flex-direction:column}button{width:100%}}
.result{margin-top:20px;border-top:1px solid var(--line);padding-top:20px}
.result[hidden]{display:none}
.score-row{display:flex;gap:20px;align-items:center;flex-wrap:wrap}
.score{font-size:56px;font-weight:800;letter-spacing:-.04em;line-height:1}
.score small{font-size:20px;color:var(--muted);font-weight:650}
.bar{height:10px;background:var(--chip);border-radius:999px;overflow:hidden;flex:1;min-width:160px}
.bar i{display:block;height:100%;width:0;background:var(--btn);border-radius:999px;transition:width .7s cubic-bezier(.22,1,.36,1)}
.coverage{font-weight:700;margin-top:14px;overflow-wrap:anywhere}
.coverage span{color:var(--muted);font-weight:550}
.findings{list-style:none;margin:18px 0 0;padding:0;display:grid;gap:10px}
.findings li{display:flex;gap:12px;border:1px solid var(--line);border-radius:12px;padding:13px 15px;background:var(--bg);overflow-wrap:anywhere}
.tag{flex:none;height:fit-content;font-size:11px;font-weight:800;letter-spacing:.06em;text-transform:uppercase;padding:3px 8px;border-radius:999px;border:1px solid var(--line)}
.tag.pass{color:var(--accent)} .tag.warn{color:var(--warn)} .tag.fail{color:var(--fail)} .tag.info{color:var(--muted)}
.findings b{display:block}
.findings p{margin:2px 0 0;color:var(--muted);font-size:14.5px}
.limits{font-size:13.5px;color:var(--muted);margin-top:16px}
.limits li{margin:4px 0}
.share{display:flex;gap:10px;flex-wrap:wrap;margin-top:16px;align-items:center}
.share code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:var(--chip);padding:8px 10px;border-radius:8px;overflow-wrap:anywhere}
.share button{background:var(--chip);color:var(--ink);padding:9px 14px;font-size:14px;width:auto}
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
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:16px;background:var(--surface)}
table{width:100%;border-collapse:collapse;font-size:15px}
th,td{text-align:left;padding:13px 16px;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
th{font-size:12.5px;letter-spacing:.07em;text-transform:uppercase;color:var(--muted)}
tr:last-child td{border-bottom:0}
td:first-child{font-weight:650}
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
.plan a.buy{display:block;text-align:center;text-decoration:none;font-weight:750;background:var(--btn);color:var(--btn-ink);border-radius:12px;padding:14px;transition:transform .12s ease,filter .12s ease}
.plan a.buy:hover{filter:brightness(1.07)}
.plan a.buy:active{transform:translateY(1px)}
details{border:1px solid var(--line);border-radius:14px;background:var(--surface);padding:16px 20px;margin-bottom:10px}
summary{font-weight:700;cursor:pointer}
details p{color:var(--muted);margin:10px 0 2px}
footer{border-top:1px solid var(--line);padding:34px 0 44px;color:var(--muted);font-size:14px}
footer .brand{font-size:16px;margin-bottom:10px}
footer nav{display:flex;gap:18px;flex-wrap:wrap;margin:12px 0}
.legal{max-width:760px}
.legal h1{font-size:clamp(30px,5vw,42px);max-width:none}
.legal h2{font-size:22px;margin-top:34px}
.legal p,.legal li{color:var(--muted)}
.legal strong{color:var(--ink)}
@media(prefers-reduced-motion:reduce){*{transition:none!important;scroll-behavior:auto!important}}`;
}

function footerHtml() {
  return `<footer><div class="wrap">
<a class="brand" href="/">${SHIELD_SVG}AccessProof</a>
<p>${ENTITY} · <a href="mailto:${CONTACT}">${CONTACT}</a></p>
<nav aria-label="Legal">
<a href="/eaa-checker">EAA checker</a><a href="/woocommerce-accessibility">WooCommerce accessibility</a><a href="/accessibility-statement-generator">Statement generator</a><a href="/terms">Terms</a><a href="/privacy">Privacy</a><a href="/refunds">Refunds</a><a href="/evidence/sample">Sample evidence pack</a><a href="${PLUGIN_REPO_URL}">Plugin on GitHub</a>
</nav>
<p>Continuous technical baseline monitoring. Not legal advice or a legal audit.</p>
</div></footer>`;
}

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
          { "@type": "Offer", name: "Store (founding pilot)", price: "29", priceCurrency: "USD", url: origin + "/#pricing", availability: "https://schema.org/InStock" },
          { "@type": "Offer", name: "Agency (founding pilot)", price: "79", priceCurrency: "USD", url: origin + "/#pricing", availability: "https://schema.org/InStock" },
        ],
        author: { "@type": "Organization", name: "OmniLertLab", email: CONTACT },
      },
      {
        "@type": "FAQPage",
        mainEntity: [
          { "@type": "Question", name: "What does the free grader check?", acceptedAnswer: { "@type": "Answer", text: "One page, fetched as static HTML: accessibility-statement link presence, image alt-text coverage, heading order, form label basics, page language, and title/meta basics. Findings are reported as detected or not detected, with coverage and limitations. The score is capped when alt text or form labels could not be sampled on the page." } },
          { "@type": "Question", name: "Does AccessProof certify my store?", acceptedAnswer: { "@type": "Answer", text: "No. AccessProof is continuous technical baseline monitoring and dated evidence. It is not legal advice or a legal audit, and no automated check can assess keyboard flow, contrast in context, or screen-reader experience." } },
          { "@type": "Question", name: "What does the paid plan add?", acceptedAnswer: { "@type": "Answer", text: "Weekly re-scans, drift alerts when new products or images break your baseline, and a dated evidence pack containing findings, coverage, scan history and manual-review items." } },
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
<meta property="og:image" content="${origin}/og.svg">
<meta property="og:image:type" content="image/svg+xml">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta name="twitter:card" content="summary_large_image">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 48 48'%3E%3Crect width='48' height='48' rx='11' fill='%230B0D12'/%3E%3Cpath d='M24 7 L37 12 V23 C37 32 31.5 38 24 40 C16.5 38 11 32 11 23 V12 Z' fill='none' stroke='%23FFFFFF' stroke-width='3'/%3E%3Cpath d='M17.5 24.5 L22 29 L31 19.5' fill='none' stroke='%232DD4BF' stroke-width='3.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E">
<script type="application/ld+json">${jsonLd}</script>
<style nonce="${nonce}">${pageCss()}</style>
</head>
<body>
<a class="skip" href="#grader">Skip to the free grader</a>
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
<input id="scan-url" name="url" type="text" inputmode="url" autocomplete="url" placeholder="your-store.example or https://your-store.example/" required>
<button type="submit" id="scan-btn">Run check</button>
</div>
<p class="hint">One page, fetched as static HTML. Findings say what was detected or not detected — with coverage and limitations on every result. The score is capped when alt text or form labels could not be sampled, so an unsampled page cannot score 100.</p>
</form>
<p class="error" id="scan-error" role="alert" hidden></p>
<div class="result" id="scan-result" hidden aria-live="polite" tabindex="-1">
<div class="score-row">
<div class="score"><span id="score-num">–</span><small>/100</small></div>
<div class="bar" role="progressbar" id="score-bar-wrap" aria-label="Baseline score" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><i id="score-bar"></i></div>
<div id="score-meta" class="hint"></div>
</div>
<p class="coverage" id="coverage-line"></p>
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
<article class="card"><span class="num">01 · FREE PLUGIN</span><h3>Audit the catalog in wp-admin</h3><p>Missing, filename-only, duplicated and title-repeated alt text across products and variations; checkout label and error basics; heading order; icon-only controls; statement presence. Merchant-approved alt drafts from product attributes — you approve every word.</p><p style="margin-top:12px"><a href="${PLUGIN_REPO_URL}">Get the plugin on GitHub</a></p></article>
<article class="card"><span class="num">02 · STATEMENT</span><h3>Generated from findings</h3><p>Your accessibility statement is drafted from what was actually detected, including unresolved manual-review items. No boilerplate claiming more than the scan supports.</p></article>
<article class="card"><span class="num">03 · MONITORING</span><h3>Drift alerts + evidence</h3><p>Weekly re-scans catch new products and images breaking your baseline. Every scan lands in a dated evidence pack you can hand to a client or a marketplace. <a href="/evidence/sample">See a sample evidence pack</a>.</p></article>
</div></div></section>

<section id="evidence"><div class="wrap">
<h2>What an evidence pack contains</h2>
<p class="sub">Dated findings, coverage and scan history — reproducible, and explicit about what was not assessed. When a client, marketplace or authority asks what your store showed and when, a dated trail is the difference between scrambling and answering.</p>
<div class="table-wrap"><table>
<thead><tr><th scope="col">Section</th><th scope="col">Contents</th></tr></thead>
<tbody>
<tr><td>Findings</td><td>Per-check detected / not detected results with sampled counts (images, headings, form fields) and the pages covered.</td></tr>
<tr><td>Coverage</td><td>Which checks could actually be sampled on each scan, and any score cap that applied because a check was unsampled.</td></tr>
<tr><td>Scan history</td><td>Every scan timestamp and score, so progress (or drift) is visible at a glance.</td></tr>
<tr><td>Manual review</td><td>Items automation cannot judge — keyboard flow, focus order, contrast in context — listed openly, never silently passed.</td></tr>
</tbody></table></div>
<p class="hint" style="margin-top:14px"><a href="/evidence/sample">View a sample evidence pack</a> generated from a real scan of a public site.</p>
</div></section>

<section id="pricing"><div class="wrap">
<h2>Pricing</h2>
<p class="sub">The plugin and grader are free. Paid plans are the external monitoring and evidence service, sold through Polar as merchant of record (Polar handles payment, invoicing and sales tax/VAT). Annual billing is two months free. See our <a href="/terms">terms</a> and <a href="/refunds">14-day refund policy</a>.</p>
<div class="toggle" role="group" aria-label="Billing period">
<button type="button" id="bill-monthly" aria-pressed="true">Monthly</button>
<button type="button" id="bill-annual" aria-pressed="false">Annual · 2 months free</button>
</div>
<div class="plans">
<article class="plan">
<h3>Store</h3>
<div class="price">$<span data-price data-monthly="29" data-annual="290">29</span><small data-per data-monthly="/month" data-annual="/year">/month</small></div>
<p class="hint">One WooCommerce store.</p>
<ul><li>Weekly re-scan of your storefront baseline (including statement-link presence)</li><li>Drift alerts when the score drops or a check regresses</li><li>Dated evidence pack (findings, coverage, scan history)</li><li>Manual-review items listed in every evidence pack</li></ul>
<a class="buy" data-checkout data-monthly="https://buy.polar.sh/polar_cl_ZsuosaAutk1EmQilbGQqrcSaj5TR9HIm5g6r51QziX6" data-annual="https://buy.polar.sh/polar_cl_9z5a1vk5x9ZSc4GOuIzbJJJ09TAxR7YLnxlwj1fMoiG" href="https://buy.polar.sh/polar_cl_ZsuosaAutk1EmQilbGQqrcSaj5TR9HIm5g6r51QziX6">Start Store plan</a><p class="hint">Founding pilot pricing, locked while you stay subscribed. 14-day refund.</p>
</article>
<article class="plan featured">
<h3>Agency</h3>
<div class="price">$<span data-price data-monthly="79" data-annual="790">79</span><small data-per data-monthly="/month" data-annual="/year">/month</small></div>
<p class="hint">Five stores, built for client work.</p>
<ul><li>Everything in Store, for 5 stores</li><li>Dated evidence pack per client store (findings, coverage, scan history)</li><li>Drift alerts across all registered stores</li><li>On-demand re-scan per store</li></ul>
<a class="buy" data-checkout data-monthly="https://buy.polar.sh/polar_cl_oO9jRY9kazvLSCDEHscREjgUU0Kv7gPkWVL630MnlDA" data-annual="https://buy.polar.sh/polar_cl_1i3g5lOIAhR6HeYivKj5Ww24hQJSDopv62AL7428fCs" href="https://buy.polar.sh/polar_cl_oO9jRY9kazvLSCDEHscREjgUU0Kv7gPkWVL630MnlDA">Start Agency plan</a><p class="hint">Founding pilot pricing, locked while you stay subscribed. 14-day refund.</p>
</article>
</div>
</div></section>

<section id="faq"><div class="wrap">
<h2>Questions, answered plainly</h2>
<details><summary>What does the free grader actually check?</summary><p>One page fetched as static HTML: accessibility-statement link presence, image alt-text coverage (empty alt counts as missing unless marked decorative; duplicated alt is penalised), heading order, form label basics (a title attribute alone is not a label), page language, and title/meta basics. Each finding states what was detected or not detected, how much was sampled, and what was not assessed. If alt text or form labels could not be sampled, the score is capped and the coverage is shown next to it.</p></details>
<details><summary>Does AccessProof certify my store?</summary><p>No — and be wary of anyone who says an automated tool can. AccessProof is continuous technical baseline monitoring and dated evidence. It is not legal advice or a legal audit. Keyboard flow, focus order, contrast in context and screen-reader experience need human review; we list those items openly instead of passing them silently.</p></details>
<details><summary>Is this an overlay widget?</summary><p>No. There is no overlay and no injected script on your storefront. The plugin audits your real catalog and checkout data in wp-admin, and every change is a real content change you approve in wp-admin.</p></details>
<details><summary>What does the paid plan add over the free plugin?</summary><p>Time. Weekly re-scans, drift alerts when your baseline regresses, and a dated evidence pack: findings, coverage and scan history. The free plugin is complete locally; the paid layer is the external monitoring service.</p></details>
<details><summary>Which stores is this for?</summary><p>WooCommerce stores selling to EU consumers, and agencies looking after them. The European Accessibility Act has applied to e-commerce services since 28 June 2025, which is why a dated baseline trail matters.</p></details>
</div></section>
</main>

${footerHtml()}

<script nonce="${nonce}">
(function(){
"use strict";
var form=document.getElementById("scan-form"),input=document.getElementById("scan-url"),
btn=document.getElementById("scan-btn"),err=document.getElementById("scan-error"),
box=document.getElementById("scan-result");
function esc(s){return String(s==null?"":s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");}
var ERRORS={
  invalid_url:"That does not look like a valid URL. Try your-store.example or the full https:// address.",
  scheme_not_allowed:"Only http:// and https:// pages can be checked.",
  credentials_not_allowed:"Remove the username/password from the URL and try again.",
  port_not_allowed:"Only standard ports (80/443) can be checked.",
  host_not_allowed:"That host cannot be checked (private, reserved or internal addresses are blocked).",
  fetch_timeout:"The page took too long to respond. Try again, or check a lighter page such as your homepage.",
  fetch_failed:"The page could not be fetched. Confirm it is publicly reachable and try again.",
  not_html:"That URL did not return an HTML page.",
  too_many_redirects:"That URL redirected too many times.",
  rate_limited:"Rate limit reached for now. Please wait a while and try again.",
  origin_not_allowed:"This check must be run from the AccessProof page itself."
};
function friendly(code){
  if(ERRORS[code])return ERRORS[code];
  if(code&&code.indexOf("upstream_status_")===0)return "The site returned HTTP "+code.slice(16)+" to our checker. It may block automated fetches; try another page.";
  if(code&&code.indexOf("redirect_")===0)return "That URL redirects somewhere we cannot check (private or non-standard target).";
  return "That check could not run ("+(code||"unknown error")+"). Confirm the URL is a public http(s) page and try again.";
}
function showError(msg){err.textContent=msg;err.hidden=false;box.hidden=true;}
function render(data,scannedUrl){
  err.hidden=true;box.hidden=false;
  document.getElementById("score-num").textContent=data.score;
  var bar=document.getElementById("score-bar"),wrap=document.getElementById("score-bar-wrap");
  wrap.setAttribute("aria-valuenow",String(data.score));
  wrap.setAttribute("aria-label","Baseline score "+data.score+" out of 100");
  bar.style.width="0";requestAnimationFrame(function(){bar.style.width=data.score+"%";});
  bar.style.background=data.score>=80?"var(--btn)":(data.score>=55?"var(--warn)":"var(--fail)");
  var cov=data.coverage||{};
  document.getElementById("score-meta").textContent="Scanned "+(data.final_url||scannedUrl)+(data.cached?" · cached result":"");
  var covText="Coverage: "+(cov.coverage_percent!=null?cov.coverage_percent:"?")+"% of checks sampled — "+
    (cov.images_sampled||0)+" images, "+(cov.headings_sampled||0)+" headings, "+(cov.form_fields_sampled||0)+" form fields on 1 page.";
  if(cov.score_capped)covText+=" Score capped at "+cov.score_cap+" because a major check could not be sampled on this page.";
  document.getElementById("coverage-line").innerHTML=esc(covText);
  document.getElementById("findings").innerHTML=(data.findings||[]).map(function(f){
    return "<li><span class='tag "+esc(f.status)+"'>"+esc(f.status)+"</span><div><b>"+esc(f.label)+"</b><p>"+esc(f.detail)+"</p></div></li>";
  }).join("");
  document.getElementById("limits").innerHTML=(data.limitations||[]).map(function(l){return "<li>"+esc(l)+"</li>";}).join("");
  var badge=document.getElementById("badge-code");
  if(data.badge_url){
    badge.textContent='<img src="'+location.origin+data.badge_url+'" alt="AccessProof baseline '+data.score+'/100">';
  }else{
    badge.textContent="Signed badge unavailable right now.";
  }
  box.scrollIntoView({behavior:"smooth",block:"nearest"});box.focus({preventScroll:true});
}
function normalize(v){
  v=v.trim();
  if(v&&!/^https?:\\/\\//i.test(v))v="https://"+v;
  return v;
}
function run(url){
  btn.disabled=true;btn.textContent="Checking…";err.hidden=true;
  fetch("/api/scan",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({url:url})})
  .then(function(r){return r.json().then(function(d){return{ok:r.ok,d:d};});})
  .then(function(x){
    if(!x.ok){showError(friendly(x.d.error));return;}
    render(x.d,url);
    history.replaceState(null,"","/?url="+encodeURIComponent(url)+"#grader");
  })
  .catch(function(){showError("Network error while running the check. Please try again.");})
  .finally(function(){btn.disabled=false;btn.textContent="Run check";});
}
form.addEventListener("submit",function(e){e.preventDefault();var v=normalize(input.value);if(v){input.value=v;run(v);}});
document.getElementById("copy-report").addEventListener("click",function(){
  var link=location.origin+"/?url="+encodeURIComponent(normalize(input.value))+"#grader";
  var b=this;
  function done(ok){b.textContent=ok?"Copied":"Copy failed — copy the address bar link";setTimeout(function(){b.textContent="Copy report link";},2200);}
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(link).then(function(){done(true);},function(){done(false);});
  }else{done(false);}
});
var monthly=document.getElementById("bill-monthly"),annual=document.getElementById("bill-annual");
function setBilling(mode){
  monthly.setAttribute("aria-pressed",mode==="monthly"?"true":"false");
  annual.setAttribute("aria-pressed",mode==="annual"?"true":"false");
  document.querySelectorAll("[data-checkout]").forEach(function(el){el.href=el.getAttribute("data-"+mode);});document.querySelectorAll("[data-price]").forEach(function(el){el.textContent=el.getAttribute("data-"+mode);});
  document.querySelectorAll("[data-per]").forEach(function(el){el.textContent=el.getAttribute("data-"+mode);});
}
monthly.addEventListener("click",function(){setBilling("monthly");});
annual.addEventListener("click",function(){setBilling("annual");});
setBilling("monthly");
// A shared ?url= link only prefills the form. It never auto-runs a scan:
// the visitor presses "Run check" themselves.
var preset=new URLSearchParams(location.search).get("url");
if(preset){input.value=preset;}
})();
</script>
</body>
</html>`;
}

function legalPage(origin, nonce, title, bodyHtml) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — AccessProof for WooCommerce</title>
<meta name="description" content="${escapeHtml(title)} for AccessProof for WooCommerce. Continuous technical baseline monitoring. Not legal advice or a legal audit.">
<link rel="canonical" href="${origin}${escapeHtml(title === "Terms of service" ? "/terms" : title === "Privacy policy" ? "/privacy" : "/refunds")}">
<meta property="og:title" content="${escapeHtml(title)} — AccessProof for WooCommerce">
<meta property="og:type" content="website">
<meta property="og:image" content="${origin}/og.svg">
<style nonce="${nonce}">${pageCss()}</style>
</head>
<body>
<a class="skip" href="#main">Skip to content</a>
<header><div class="wrap nav">
<a class="brand" href="/">${SHIELD_SVG}AccessProof <small>for WooCommerce</small></a>
<nav aria-label="Primary"><a href="/#grader" class="cta-link">Free grader</a></nav>
</div></header>
<main id="main"><div class="wrap legal" style="padding:48px 20px">
<h1>${escapeHtml(title)}</h1>
${bodyHtml}
</div></main>
${footerHtml()}
</body>
</html>`;
}

/* ---------------- SEO guide pages (LAUNCH_PLAN §5) ----------------
 * Three answer-first guides, each with a working grader entry form
 * (GET /?url=…#grader — landing prefills, visitor presses Run check;
 * never auto-scans). Claim rules apply: detected/not detected, no
 * compliance determination, footer line on every page. */
const SEO_PAGES = {
  "/eaa-checker": {
    title: "EAA checker for WooCommerce stores — free baseline check",
    description: "Free EAA technical-baseline checker for WooCommerce: accessibility-statement presence, product image alt text, heading order and form labels on one page, with coverage and limitations stated. Not legal advice or a legal audit.",
    h1: "EAA checker: what a technical check can — and cannot — tell you",
    lede: "The European Accessibility Act has applied to e-commerce services since 28 June 2025. This free checker looks for the provable technical-baseline gaps on one page of your store — statement presence, image alt text, heading order, form labels — and states its coverage honestly.",
    sections: [
      ["What does this EAA checker actually check?", "One public page, fetched as static HTML: whether an accessibility-statement link is detected, image alt-text coverage (missing, empty and duplicated alt), heading order, form label basics, page language and title/meta basics. Every finding is phrased as detected or not detected, with how much was sampled. If alt text or form labels could not be sampled, the score is capped and the coverage is shown next to it."],
      ["What can it not establish?", "A one-page automated check cannot establish that a store meets the EAA, and AccessProof never makes that determination. Keyboard flow, focus order, contrast in context, screen-reader experience, PDFs and third-party embeds all need human review. Treat the result as a dated baseline and a fix list — not a legal conclusion."],
      ["Why does the accessibility statement matter?", "It is the public record shoppers and regulators can find first. A statement that matches your actual findings — including known limitations and manual-review items — is more credible than boilerplate. Our <a href=\"/accessibility-statement-generator\">statement generator guide</a> shows the honest structure, and the free plugin drafts one from your real catalog audit."],
      ["What should you do after the check?", "Fix the worst findings first (usually missing product-image alt text), publish or correct your accessibility statement, then re-check. The free plugin audits your whole catalog in wp-admin; paid plans re-scan weekly and keep dated evidence packs so changes are recorded, not remembered. See <a href=\"/#pricing\">pricing</a> or the <a href=\"/woocommerce-accessibility\">WooCommerce accessibility guide</a>."],
    ],
    faq: [
      ["Is this EAA checker free?", "Yes. The grader is zero-login and free. The WordPress plugin's local catalog audit is also free; paid plans add weekly re-scans, drift alerts and dated evidence packs."],
      ["Does a high score mean my store meets the EAA?", "No. The score summarises detected technical-baseline signals on one sampled page, with coverage stated. It is not a legal determination. Continuous technical baseline monitoring. Not legal advice or a legal audit."],
    ],
  },
  "/accessibility-statement-generator": {
    title: "Accessibility statement generator for WooCommerce — honest draft, not boilerplate",
    description: "Generate an honest accessibility statement from your actual WooCommerce findings: known limitations and manual-review items listed, never a compliance claim. Free checker plus plugin generator. Not legal advice or a legal audit.",
    h1: "Accessibility statement generator: a draft from your findings, not boilerplate",
    lede: "Most accessibility statements fail the same way: copied text claiming more than the store can prove. AccessProof drafts your statement from what its audit actually detected — and lists what still needs manual review.",
    sections: [
      ["What should an honest accessibility statement contain?", "Who operates the store and how to contact them about accessibility; which standard you are working towards; what you have checked and when; known limitations stated plainly (for example product images still missing alt text); manual-review items you have not yet assessed; and how shoppers can report a barrier. Dates matter: a statement with a check date and a fix list is evidence; undated boilerplate is decoration."],
      ["How does the AccessProof generator work?", "The free plugin audits your catalog alt text, checkout basics and existing statement presence in wp-admin, then builds a draft statement from those findings. The draft is saved as a draft page only, starts with a visible checklist and bracketed placeholders, and is not publish-ready until you review it, replace the placeholders, publish it and link it from your footer. It never claims compliance."],
      ["Check your current statement first", "Run the free checker below on your homepage: it reports whether a statement link is detected on that page. Not detected usually means the statement is missing, unlinked from the footer, or published under a title the checker cannot recognise — all worth fixing, because shoppers and auditors look in the footer first."],
      ["Keep it current", "A statement goes stale as products change. Paid plans re-scan weekly, alert you when new products break the baseline you fixed, and keep dated evidence packs (findings, coverage, scan history, manual-review items) behind the statement. Start with the <a href=\"/eaa-checker\">EAA checker</a> or read the <a href=\"/woocommerce-accessibility\">WooCommerce accessibility guide</a>."],
    ],
    faq: [
      ["Does the generator publish the statement for me?", "No. It creates a draft page with a checklist and placeholders. You review, complete, publish and link it from your footer yourself — nothing is auto-published."],
      ["Can I use the statement as proof my store meets the EAA?", "No. The statement records what was checked, what was found and what remains for manual review. That honesty is the point. Continuous technical baseline monitoring. Not legal advice or a legal audit."],
    ],
  },
  "/woocommerce-accessibility": {
    title: "WooCommerce accessibility: catalog alt text, checkout labels and evidence",
    description: "WooCommerce accessibility guide: the four product-image alt-text failure classes, checkout label and error basics, heading order, and how to keep dated evidence. Free grader and plugin. Not legal advice or a legal audit.",
    h1: "WooCommerce accessibility starts in your catalog",
    lede: "For most WooCommerce stores the biggest provable gaps are not exotic: product images screen readers cannot describe, checkout fields without real labels, and no findable accessibility statement. Here is how each failure class works and how to fix it.",
    sections: [
      ["The four alt-text failure classes", "<strong>Missing</strong> — no alt text at all, including variation images merchants forget exist. <strong>Filename-only</strong> — alt text like IMG_2041, which tells a screen-reader shopper nothing. <strong>Duplicated</strong> — the same alt copied across different images. <strong>Title-repeated</strong> — alt that just repeats the product title. The free plugin counts all four across featured, gallery and variation images, worst first, and drafts replacements from product names, attributes and categories for your approval — nothing saves without it. Purely decorative images can be marked decorative so they stop counting as missing."],
      ["Checkout label and error basics", "Every checkout field needs a real, programmatically associated label — a placeholder or title attribute alone is not a label. Errors should be announced and tied to the field, not shown by colour alone. AccessProof checks what WordPress and WooCommerce APIs can prove (checkout type, defined field labels, heading order, empty-titled menu items) and marks rendered-page items — keyboard flow, contrast, error announcements, icon-button names — as manual review instead of guessing."],
      ["Headings, menus and icon-only controls", "Heading order is how screen-reader shoppers skim. Skipped levels and empty headings break that map, and icon-only buttons without accessible names are unlabelled controls. The grader samples heading order on one page; the plugin checks shop/product content and menu items locally."],
      ["Manual checks worth doing yourself", "Tab through your checkout with the keyboard only and confirm you can see focus and complete an order. Zoom to 200% and check nothing is cut off. Try your product page with a screen reader and listen to how images are announced. Then publish an <a href=\"/accessibility-statement-generator\">honest accessibility statement</a> listing what you found and what is left. Run the free checker below first, or the <a href=\"/eaa-checker\">EAA checker guide</a> for the regulatory context."],
    ],
    faq: [
      ["Is an accessibility overlay widget enough for WooCommerce?", "AccessProof is not an overlay and injects no storefront script. It audits your real catalog and checkout data in wp-admin, and every fix is a real content change you approve."],
      ["What does the free plugin check that the grader cannot?", "The grader samples one public page. The plugin audits your whole published catalog (featured, gallery and variation images), statement presence across pages/menus/widgets, and checkout/template basics locally — no account, no tracking, no external calls in the free tier."],
    ],
  },
};

function seoPageHtml(origin, nonce, path) {
  const page = SEO_PAGES[path];
  const jsonLd = JSON.stringify({
    "@context": "https://schema.org",
    "@graph": [
      { "@type": "WebPage", name: page.title, url: origin + path,
        description: page.description,
        isPartOf: { "@type": "WebSite", name: "AccessProof for WooCommerce", url: origin + "/" } },
      { "@type": "FAQPage", mainEntity: page.faq.map(([q, a]) => ({
          "@type": "Question", name: q,
          acceptedAnswer: { "@type": "Answer", text: a } })) },
    ],
  }).replaceAll("<", "\\u003c");
  const sections = page.sections.map(([h, body]) =>
    `<section><div class="wrap legal"><h2>${h}</h2><p>${body}</p></div></section>`).join("\n");
  const faq = page.faq.map(([q, a]) =>
    `<details><summary>${escapeHtml(q)}</summary><p>${escapeHtml(a)}</p></details>`).join("\n");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(page.title)} — AccessProof</title>
<meta name="description" content="${escapeHtml(page.description)}">
<link rel="canonical" href="${origin}${path}">
<meta property="og:title" content="${escapeHtml(page.title)}">
<meta property="og:description" content="${escapeHtml(page.description)}">
<meta property="og:type" content="article">
<meta property="og:url" content="${origin}${path}">
<meta property="og:image" content="${origin}/og.svg">
<meta name="twitter:card" content="summary_large_image">
<script type="application/ld+json">${jsonLd}</script>
<style nonce="${nonce}">${pageCss()}</style>
</head>
<body>
<a class="skip" href="#grader">Skip to the free checker</a>
<header><div class="wrap nav">
<a class="brand" href="/">${SHIELD_SVG}AccessProof <small>for WooCommerce</small></a>
<nav aria-label="Primary">
<a href="/eaa-checker">EAA checker</a>
<a href="/woocommerce-accessibility">WooCommerce accessibility</a>
<a href="/accessibility-statement-generator">Statement generator</a>
<a class="cta-link" href="/#grader">Free grader</a>
</nav></div></header>
<main id="main">
<div class="wrap hero">
<p class="eyebrow">Free checker · No signup</p>
<h1>${escapeHtml(page.h1)}</h1>
<p class="lede">${escapeHtml(page.lede)}</p>
<div class="grader" id="grader">
<form action="/" method="get">
<label for="seo-scan-url">Check your store homepage</label>
<div class="row">
<input id="seo-scan-url" name="url" type="text" inputmode="url" autocomplete="url" placeholder="your-store.example or https://your-store.example/" required>
<button type="submit">Run free check</button>
</div>
</form>
<p class="hint">Opens the free grader with your URL filled in — you press “Run check” there. One public page, detected/not-detected findings, coverage and limitations stated. Continuous technical baseline monitoring. Not legal advice or a legal audit.</p>
</div>
</div>
${sections}
<section id="faq"><div class="wrap legal">
<h2>Frequently asked questions</h2>
${faq}
<p>Questions: <a href="mailto:${CONTACT}">${CONTACT}</a> · <a href="/#pricing">Pricing</a> · <a href="/evidence/sample">Sample evidence pack</a></p>
</div></section>
</main>
${footerHtml()}
</body>
</html>`;
}


const LEGAL_UPDATED = "Last updated: 12 December 2026.";

function termsHtml() {
  return `<p>${LEGAL_UPDATED}</p>
<p>AccessProof for WooCommerce ("AccessProof", "the service") is operated by <strong>${ENTITY}</strong>. Contact: <a href="mailto:${CONTACT}">${CONTACT}</a>.</p>
<h2>What the service is</h2>
<p>AccessProof provides a free WooCommerce plugin, a free one-page web grader, and paid monitoring: weekly re-scans of a registered storefront page, drift alerts, and a dated evidence pack (findings, coverage, scan history). Findings describe what was <strong>detected or not detected</strong> in scanned pages, with coverage and limitations stated on every report.</p>
<h2>Claim limits</h2>
<p><strong>Continuous technical baseline monitoring. Not legal advice or a legal audit.</strong> AccessProof does not certify any store, does not determine whether any law has been met or breached, and cannot assess keyboard flow, focus order, contrast in context, or screen-reader experience. You remain responsible for your own legal obligations and for human review of manual-check items.</p>
<h2>Plans, payment and merchant of record</h2>
<p>Paid plans (Store: 1 store; Agency: 5 stores) are sold through <strong>Polar</strong> as merchant of record. Polar processes payment, issues invoices/receipts, and handles sales tax/VAT where applicable. Prices are in USD. Your subscription renews automatically until cancelled; cancellation stops future renewals and monitoring, and your dated evidence page remains readable. Refunds are covered by our <a href="/refunds">refund policy</a>.</p>
<h2>License keys and registered stores</h2>
<p>A license key may be activated only for the number of stores in your plan. Keys are bound to the store URL registered with them. Do not share keys outside your organisation or agency client work covered by your plan. We may suspend keys used to evade store limits or abuse the service.</p>
<h2>Acceptable use</h2>
<p>Only scan or register sites you own or are authorised to assess. Do not use the grader or API to probe third-party systems, evade rate limits, or submit unlawful content. We may rate-limit or block abusive traffic.</p>
<h2>Availability</h2>
<p>The service is provided on a best-effort basis. Scans depend on your site being publicly reachable; bot protection, downtime, or JavaScript-only rendering can limit or prevent a scan, and reports state when coverage is partial. We may change or discontinue features with reasonable notice to paying customers.</p>
<h2>Liability</h2>
<p>To the extent permitted by law, our total liability arising from the service is limited to the fees you paid for it in the 12 months before the claim. Nothing in these terms limits liability that cannot be limited by law, or affects your statutory rights as a consumer.</p>
<h2>Governing law</h2>
<p>These terms are governed by the law of England and Wales.</p>`;
}

function privacyHtml() {
  return `<p>${LEGAL_UPDATED}</p>
<p>Data controller: <strong>${ENTITY}</strong>. Contact: <a href="mailto:${CONTACT}">${CONTACT}</a>.</p>
<h2>What we collect and why</h2>
<ul>
<li><strong>Free grader:</strong> the URL you submit and the scan result, cached briefly (up to 15 minutes) to avoid re-fetching. Your IP address is hashed for rate limiting; the raw IP is not stored in our database.</li>
<li><strong>Paid monitoring:</strong> your license key (stored only as a one-way hash), registered store URL, scan results and timestamps, a hashed evidence-page token, the Polar customer/subscription identifiers needed to stop monitoring on cancellation, and — if the plugin sends it — an admin email address for drift alerts. This is what makes weekly re-scans, drift alerts and dated evidence packs work.</li>
<li><strong>Email:</strong> if you write to us or join the founding pilot, we keep your message to reply and to operate the pilot.</li>
</ul>
<p>The free plugin runs its catalog audit locally in your wp-admin. It contacts this service only when you save or validate a license key, register for monitoring, request a scan, or check monitoring status, sending the key, your site's home URL and, on registration, an admin email if you provide one. No catalog, customer, order or personal data is sent by the plugin.</p>
<h2>Processors</h2>
<p>We use <strong>Cloudflare</strong> (hosting, database, cache), <strong>Polar</strong> (merchant of record: payment, invoicing, tax — Polar's own privacy policy applies to checkout data), and <strong>Telegram</strong> (internal sale/drift alerts to us; no customer personal data beyond store URL and score is included), and <strong>Postmark</strong> (drift-alert email to the admin address you registered, when email alerts are enabled). We do not sell personal data and we set no tracking or advertising cookies on this site.</p>
<h2>Retention</h2>
<p>Grader cache entries expire within minutes. Monitoring records (store URL, scan history) are kept while your subscription or pilot is active and for a reasonable period afterwards so your evidence page remains readable; ask us to delete them at any time. Webhook event ids are kept to prevent duplicate processing.</p>
<h2>Your rights</h2>
<p>You may request access, correction, export or deletion of your data, and object to or restrict processing, by writing to <a href="mailto:${CONTACT}">${CONTACT}</a>. You also have the right to complain to the UK Information Commissioner's Office (ICO) or your local data-protection authority.</p>
<h2>Security</h2>
<p>License keys and evidence tokens are stored hashed, badges are cryptographically signed, and evidence pages are reachable only via an unguessable token link. Treat your evidence link and license key as secrets.</p>`;
}

function refundsHtml() {
  return `<p>${LEGAL_UPDATED}</p>
<p>AccessProof paid plans are sold through <strong>Polar</strong> as merchant of record, operated by <strong>${ENTITY}</strong>.</p>
<h2>14-day refund</h2>
<p>If you are not satisfied, you may request a <strong>full refund within 14 days of purchase</strong> — no reason required. Write to <a href="mailto:${CONTACT}">${CONTACT}</a> from the email used at checkout, or use Polar's customer portal. Refunds are issued by Polar to the original payment method; timing depends on your bank.</p>
<h2>Renewals and cancellation</h2>
<p>Subscriptions renew automatically until cancelled. You can cancel at any time via Polar's customer portal or by emailing us; cancellation stops future renewals and monitoring at the end of the paid period, and your dated evidence page remains readable. Renewal charges are refundable within 14 days of the renewal date on the same terms.</p>
<h2>Statutory rights</h2>
<p>This policy is in addition to, and does not limit, any statutory consumer rights you have, including distance-selling withdrawal rights where they apply.</p>`;
}

/* ---------------- license validation + site binding ----------------
 * A key is valid only when ALL of these hold: Polar says the key is
 * granted/active (empty/unknown status is invalid), it is not expired,
 * its benefit maps to a known tier (unknown benefit is invalid), a
 * site_url is supplied, and that site is activated within the tier cap
 * (Store 1, Agency 5) in D1. Without D1 the answer is
 * valid:false / storage_not_configured — never a guessed valid:true.
 * Keys are stored only as SHA-256 hashes. Because the raw key is never
 * stored, weekly re-validation and cancellation webhooks key off the
 * Polar identifiers captured at validation time (license id, customer
 * id/email, subscription id) — see revalidateLicense() and the webhook
 * deactivation path. Every failure keeps a distinct `reason` (plus a
 * human `message`) end to end so the plugin never has to guess.
 */

const LICENSE_REASON_MESSAGES = {
  not_configured: "Paid monitoring is not configured on the AccessProof service yet. Your key has not been checked; try again once the founding pilot opens.",
  benefit_mapping_not_configured: "Paid monitoring is not fully configured on the AccessProof service yet (plan mapping missing). Your key has not been accepted; contact hi@omnilert.tech.",
  storage_not_configured: "Paid monitoring storage is not configured on the AccessProof service yet. Your key was not activated; try again later.",
  storage_error: "The AccessProof service could not store your activation. Try Validate now again in a few minutes.",
  not_found: "That license key was not recognised. Check for typos, and that you pasted the key from your Polar receipt email.",
  expired: "That license key has expired. Renew the subscription in Polar, then validate again.",
  revoked: "That license key has been revoked. If this is unexpected, contact hi@omnilert.tech from the checkout email.",
  not_active: "That license key is not active (cancelled, revoked or disabled). Check the subscription in Polar, then validate again.",
  unknown_status: "Polar returned an unrecognised license status, so the key was not accepted. Try again later or contact hi@omnilert.tech.",
  unknown_benefit: "That key belongs to a product AccessProof does not recognise for monitoring. Check you pasted the AccessProof Store/Agency key.",
  activation_limit_reached: "This license is already activated for the maximum number of stores in its plan (Store 1, Agency 5). Note www.example.com and example.com count as the same store. Deactivate another store or upgrade, then validate again.",
  site_url_required: "A site URL is required so the license can be bound to this store.",
  invalid_site_url: "The site URL could not be used for monitoring. It must be a public http(s) URL.",
  site_not_registered: "This store is not registered for monitoring under that license yet. Save/validate the license in the plugin first.",
  missing_key: "No license key was supplied.",
  upstream_unreachable: "The AccessProof service could not reach Polar to check the key. Try again in a few minutes.",
  upstream_error: "Polar returned an error while checking the key. Try again in a few minutes.",
  rate_limited: "Too many license checks for now. Wait a while and try again.",
};
function licenseReasonMessage(reason) {
  return LICENSE_REASON_MESSAGES[reason] ||
    "License check failed (" + reason + "). Try Validate now again, or contact hi@omnilert.tech.";
}

export function normalizeSiteUrl(raw) {
  const check = validateUrlForFetch(typeof raw === "string" ? raw : "");
  if (!check.ok) return null;
  const u = check.url;
  const path = u.pathname.replace(/\/+$/, "");
  // www. and apex are the same store for activation identity, so a
  // Store customer who registers www.example.com and later validates
  // example.com does not burn their single slot on a phantom site.
  const host = u.hostname.toLowerCase().replace(/^www\./, "");
  return {
    siteUrl: u.origin + (path || "/"),
    siteKey: (host + path).slice(0, 300),
    host,
  };
}

function polarMetaFrom(data) {
  const customer = (data && data.customer) || {};
  return {
    polarLicenseId: (data && (data.id || data.license_key_id)) || null,
    customerId: (data && (data.customer_id || customer.id)) || null,
    customerEmail: ((data && (data.customer_email || customer.email || data.email)) || "")
      .toString().trim().toLowerCase() || null,
    subscriptionId: (data && data.subscription_id) || null,
    status: data && data.status ? String(data.status).toLowerCase() : null,
  };
}

async function recordLicenseMeta(env, licenseHash, meta) {
  if (!meta) return;
  try {
    await env.DB.prepare(
      "UPDATE licenses SET polar_license_id = COALESCE(?, polar_license_id), " +
      "customer_id = COALESCE(?, customer_id), customer_email = COALESCE(?, customer_email), " +
      "subscription_id = COALESCE(?, subscription_id), license_status = ?, " +
      "last_validated_at = ?, deactivated_at = NULL, deactivation_reason = NULL " +
      "WHERE license_hash = ?"
    ).bind(meta.polarLicenseId, meta.customerId, meta.customerEmail,
      meta.subscriptionId, meta.status, new Date().toISOString(), licenseHash).run();
  } catch { /* pre-migration DB: identifiers simply are not stored yet */ }
}

async function activateSite(env, licenseHash, tier, site, meta = null) {
  const db = env.DB;
  const now = new Date().toISOString();
  await ensureSchema(env);
  await db.prepare(
    "INSERT INTO licenses (license_hash, tier, created_at, updated_at) VALUES (?, ?, ?, ?) " +
    "ON CONFLICT(license_hash) DO UPDATE SET tier = excluded.tier, updated_at = excluded.updated_at"
  ).bind(licenseHash, tier, now, now).run();
  await recordLicenseMeta(env, licenseHash, meta);
  // Match the normalised key and the legacy www. key, so sites activated
  // before www-stripping are recognised instead of double-counted.
  let existing = await db.prepare(
    "SELECT id, site_url, site_host, active FROM sites WHERE license_hash = ? AND site_host = ?"
  ).bind(licenseHash, site.siteKey).first();
  if (!existing) {
    existing = await db.prepare(
      "SELECT id, site_url, site_host, active FROM sites WHERE license_hash = ? AND site_host = ?"
    ).bind(licenseHash, ("www." + site.siteKey).slice(0, 300)).first();
    if (existing) {
      try {
        await db.prepare("UPDATE sites SET site_host = ? WHERE id = ?")
          .bind(site.siteKey, existing.id).run();
      } catch { /* unique clash: keep legacy key, still the same site */ }
    }
  }
  const cap = TIER_SITE_CAPS[tier] || 0;
  if (existing && existing.active === 1) {
    return { ok: true, siteId: existing.id, existing: true };
  }
  if (existing) {
    // Reactivation after cancellation/deactivation, cap-checked in the
    // same statement so parallel reactivations cannot exceed the cap.
    const res = await db.prepare(
      "UPDATE sites SET active = 1, deactivated_at = NULL, deactivation_reason = NULL " +
      "WHERE id = ? AND (SELECT COUNT(*) FROM sites WHERE license_hash = ? AND active = 1) < ?"
    ).bind(existing.id, licenseHash, cap).run().catch(async () =>
      // Pre-migration DB without deactivation columns.
      db.prepare(
        "UPDATE sites SET active = 1 WHERE id = ? AND " +
        "(SELECT COUNT(*) FROM sites WHERE license_hash = ? AND active = 1) < ?"
      ).bind(existing.id, licenseHash, cap).run());
    const changes = res && res.meta ? res.meta.changes : 0;
    if (changes === 0) return { ok: false, reason: "activation_limit_reached" };
    return { ok: true, siteId: existing.id, existing: true, reactivated: true };
  }
  // Atomic cap: the count check and the insert are one statement, so
  // parallel validations for different sites cannot both slip under
  // Store 1 / Agency 5 (the old count-then-insert could).
  // Placeholder token hash: the usable evidence token is issued by
  // /api/site/register, so validation alone never leaks a live link.
  const placeholderHash = await sha256Hex(randomToken());
  const inserted = await db.prepare(
    "INSERT INTO sites (license_hash, site_url, site_host, evidence_token_hash, created_at, active) " +
    "SELECT ?, ?, ?, ?, ?, 1 " +
    "WHERE (SELECT COUNT(*) FROM sites WHERE license_hash = ? AND active = 1) < ?"
  ).bind(licenseHash, site.siteUrl, site.siteKey, placeholderHash, now, licenseHash, cap).run();
  const changes = inserted && inserted.meta ? inserted.meta.changes : 0;
  if (changes === 0) {
    // Lost a race with an identical registration? Then it exists now.
    const raced = await db.prepare(
      "SELECT id FROM sites WHERE license_hash = ? AND site_host = ? AND active = 1"
    ).bind(licenseHash, site.siteKey).first();
    if (raced) return { ok: true, siteId: raced.id, existing: true };
    return { ok: false, reason: "activation_limit_reached" };
  }
  const siteId = inserted && inserted.meta ? inserted.meta.last_row_id : null;
  return { ok: true, siteId, existing: false };
}

async function findSite(env, licenseHash, site) {
  const row = await env.DB.prepare(
    "SELECT * FROM sites WHERE license_hash = ? AND site_host = ?"
  ).bind(licenseHash, site.siteKey).first().catch(() => null);
  if (row) return row;
  return env.DB.prepare(
    "SELECT * FROM sites WHERE license_hash = ? AND site_host = ?"
  ).bind(licenseHash, ("www." + site.siteKey).slice(0, 300)).first().catch(() => null);
}

async function validateLicense(env, key, siteUrlRaw, opts = {}) {
  const fail = (reason, extra = {}) =>
    ({ valid: false, reason, message: licenseReasonMessage(reason), tier: null, ...extra });
  if (!env.POLAR_ACCESS_TOKEN || !env.POLAR_ORGANIZATION_ID) return fail("not_configured");
  let tiers = {};
  try { tiers = JSON.parse(env.POLAR_BENEFIT_TIERS || "{}"); } catch { tiers = {}; }
  if (!tiers || typeof tiers !== "object" || Object.keys(tiers).length === 0) {
    return fail("benefit_mapping_not_configured");
  }
  // Polar validate requires benefit_id; try each mapped benefit until granted.
  let res = null;
  for (const benefitId of Object.keys(tiers)) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      res = await fetch("https://api.polar.sh/v1/license-keys/validate", {
        method: "POST",
        signal: ctrl.signal,
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer " + String(env.POLAR_ACCESS_TOKEN).trim(),
          "Polar-Version": "2026-10",
          "User-Agent": "AccessProof/1.3 (+https://accessproof.omnilert.tech)",
        },
        body: JSON.stringify({ key, organization_id: env.POLAR_ORGANIZATION_ID, benefit_id: benefitId }),
      });
    } catch {
      clearTimeout(timer);
      return fail("upstream_unreachable", { httpStatus: 502 });
    }
    clearTimeout(timer);
    if (res.status !== 404 && res.status !== 422) break;
    res = null;
  }
  if (!res) return fail("not_found");
  if (!res.ok) return fail("upstream_error", { httpStatus: 502 });
  let data;
  try { data = await res.json(); } catch { return fail("upstream_error", { httpStatus: 502 }); }

  const meta = polarMetaFrom(data);
  const status = meta.status || "";
  const expiresAt = data.expires_at || null;
  const expired = expiresAt ? Date.parse(expiresAt) < Date.now() : false;
  if (expired) return fail("expired", { status: status || null, expires_at: expiresAt });
  if (status === "revoked" || status === "disabled") {
    return fail("revoked", { status, expires_at: expiresAt });
  }
  if (data.valid === false || (status !== "granted" && status !== "active")) {
    return fail(status === "" ? "unknown_status" : "not_active",
      { status: status || null, expires_at: expiresAt });
  }
  const benefitId = data.benefit_id || (data.benefit && data.benefit.id) || null;
  const tier = benefitId ? tiers[benefitId] : null;
  if (tier !== "store" && tier !== "agency") {
    return fail("unknown_benefit", { status, expires_at: expiresAt });
  }
  const site = normalizeSiteUrl(siteUrlRaw);
  if (!site) return fail(siteUrlRaw ? "invalid_site_url" : "site_url_required",
    { tier, status, expires_at: expiresAt });
  if (!env.DB) return fail("storage_not_configured", { tier, status, expires_at: expiresAt });
  const licenseHash = await sha256Hex(key);
  if (opts.activate === false) {
    // Status checks must not consume an activation slot.
    let existing = null;
    try {
      await ensureSchema(env);
      existing = await findSite(env, licenseHash, site);
    } catch {
      return fail("storage_error", { tier, status, expires_at: expiresAt, httpStatus: 503 });
    }
    if (!existing) {
      return fail("site_not_registered", { tier, status, expires_at: expiresAt, licenseHash, site });
    }
    await recordLicenseMeta(env, licenseHash, meta).catch(() => {});
    return {
      valid: true, tier, plan: tier, status, expires_at: expiresAt,
      site_url: existing.site_url, site_id: existing.id, licenseHash, site,
      site_newly_activated: false, sites_allowed: TIER_SITE_CAPS[tier],
      customer_email: meta.customerEmail,
    };
  }
  let activation;
  try {
    activation = await activateSite(env, licenseHash, tier, site, meta);
  } catch {
    return fail("storage_error", { tier, status, expires_at: expiresAt, httpStatus: 503 });
  }
  if (!activation.ok) {
    return fail(activation.reason, { tier, status, expires_at: expiresAt });
  }
  return {
    valid: true, tier, plan: tier, status, expires_at: expiresAt,
    site_url: site.siteUrl, site_id: activation.siteId, licenseHash, site,
    site_newly_activated: !activation.existing,
    sites_allowed: TIER_SITE_CAPS[tier],
    customer_email: meta.customerEmail,
  };
}

function licenseKeyFrom(value) {
  const raw = value && typeof value.key === "string" ? value.key
    : value && typeof value.license_key === "string" ? value.license_key : "";
  return raw.trim();
}

/* ---------------- deactivation (cancellation / revocation) ----------------
 * Terms promise cancellation stops monitoring while the evidence page
 * stays readable, so deactivation flips sites.active to 0 (rescan-all
 * and scan-now stop) and never deletes scans or the evidence token.
 */

async function deactivateSites(env, whereSql, bindArgs, reason) {
  if (!env.DB) return 0;
  await ensureSchema(env);
  const now = new Date().toISOString();
  try {
    const res = await env.DB.prepare(
      "UPDATE sites SET active = 0, deactivated_at = ?, deactivation_reason = ? " +
      "WHERE active = 1 AND " + whereSql
    ).bind(now, reason, ...bindArgs).run();
    return res && res.meta ? Number(res.meta.changes) || 0 : 0;
  } catch {
    try {
      const res = await env.DB.prepare(
        "UPDATE sites SET active = 0 WHERE active = 1 AND " + whereSql
      ).bind(...bindArgs).run();
      return res && res.meta ? Number(res.meta.changes) || 0 : 0;
    } catch { return 0; }
  }
}

async function deactivateLicense(env, licenseHash, reason) {
  const n = await deactivateSites(env, "license_hash = ?", [licenseHash], reason);
  try {
    await env.DB.prepare(
      "UPDATE licenses SET deactivated_at = ?, deactivation_reason = ?, license_status = ? " +
      "WHERE license_hash = ?"
    ).bind(new Date().toISOString(), reason, reason, licenseHash).run();
  } catch { /* pre-migration */ }
  return n;
}

// Webhook path: match by stored Polar customer id / email / subscription
// id / license id, whichever the event carries. No match (or a
// pre-migration DB without those columns) deactivates nothing and is
// reported honestly as 0 — the weekly re-validation is the backstop.
async function deactivateByCustomer(env, { customerId, customerEmail, subscriptionId, polarLicenseId }, reason) {
  if (!env.DB) return 0;
  await ensureSchema(env);
  const clauses = [], args = [];
  if (customerId) { clauses.push("customer_id = ?"); args.push(customerId); }
  if (customerEmail) { clauses.push("LOWER(customer_email) = ?"); args.push(customerEmail.toLowerCase()); }
  if (subscriptionId) { clauses.push("subscription_id = ?"); args.push(subscriptionId); }
  if (polarLicenseId) { clauses.push("polar_license_id = ?"); args.push(polarLicenseId); }
  if (clauses.length === 0) return 0;
  let licenses = [];
  try {
    const rows = await env.DB.prepare(
      "SELECT license_hash FROM licenses WHERE " + clauses.join(" OR ")
    ).bind(...args).all();
    licenses = rows && rows.results ? rows.results : [];
  } catch { return 0; }
  // Also match a site admin_email equal to the checkout email, for
  // registrations where Polar never returned a customer identity.
  let total = 0;
  for (const lic of licenses) total += await deactivateLicense(env, lic.license_hash, reason);
  if (customerEmail) {
    total += await deactivateSites(env, "LOWER(admin_email) = ?",
      [customerEmail.toLowerCase()], reason);
  }
  return total;
}

/* ---------------- weekly re-validation against Polar ----------------
 * rescan-all re-checks every license that has a stored Polar license id
 * (or subscription id) before scanning. Revoked / disabled / expired /
 * cancelled licenses deactivate their sites and are not scanned. A
 * benefit change to a smaller tier deactivates excess sites (oldest
 * kept). Upstream errors and missing identifiers never deactivate:
 * they are reported as unknown/skipped and the site is still scanned,
 * so a Polar outage cannot silently stop a paying customer's service.
 */

async function polarGet(env, path) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 8000);
  try {
    const res = await fetch("https://api.polar.sh" + path, {
      method: "GET",
      signal: ctrl.signal,
      headers: { Authorization: "Bearer " + String(env.POLAR_ACCESS_TOKEN).trim() },
    });
    if (res.status === 404) return { state: "not_found" };
    if (!res.ok) return { state: "unknown", httpStatus: res.status };
    const data = await res.json().catch(() => null);
    if (!data) return { state: "unknown" };
    return { state: "ok", data };
  } catch {
    return { state: "unknown" };
  } finally {
    clearTimeout(timer);
  }
}

const DEAD_LICENSE_STATUSES = new Set(["revoked", "disabled", "cancelled", "canceled", "expired"]);
const DEAD_SUBSCRIPTION_STATUSES = new Set(["canceled", "cancelled", "revoked", "unpaid", "incomplete_expired"]);

async function revalidateLicense(env, lic) {
  if (!env.POLAR_ACCESS_TOKEN) return { state: "skipped", reason: "polar_not_configured" };
  let tiers = {};
  try { tiers = JSON.parse(env.POLAR_BENEFIT_TIERS || "{}"); } catch { tiers = {}; }
  if (lic.polar_license_id) {
    const got = await polarGet(env, "/v1/license-keys/" + encodeURIComponent(lic.polar_license_id));
    if (got.state === "not_found") return { state: "revoked", reason: "license_not_found" };
    if (got.state !== "ok") return { state: "unknown", reason: "polar_unreachable" };
    const data = got.data;
    const status = String(data.status || "").toLowerCase();
    const expiresAt = data.expires_at || null;
    if (expiresAt && Date.parse(expiresAt) < Date.now()) return { state: "expired", reason: "expired" };
    if (DEAD_LICENSE_STATUSES.has(status)) return { state: status === "expired" ? "expired" : "revoked", reason: status };
    if (status !== "granted" && status !== "active") {
      return { state: "unknown", reason: "unknown_status_" + (status || "empty") };
    }
    const benefitId = data.benefit_id || (data.benefit && data.benefit.id) || null;
    const tier = benefitId ? tiers[benefitId] : null;
    return { state: "valid", tier: tier === "store" || tier === "agency" ? tier : lic.tier };
  }
  if (lic.subscription_id) {
    const got = await polarGet(env, "/v1/subscriptions/" + encodeURIComponent(lic.subscription_id));
    if (got.state === "not_found") return { state: "cancelled", reason: "subscription_not_found" };
    if (got.state !== "ok") return { state: "unknown", reason: "polar_unreachable" };
    const status = String(got.data.status || "").toLowerCase();
    if (DEAD_SUBSCRIPTION_STATUSES.has(status)) return { state: "cancelled", reason: status };
    if (status === "active" || status === "trialing") return { state: "valid", tier: lic.tier };
    return { state: "unknown", reason: "unknown_status_" + (status || "empty") };
  }
  return { state: "skipped", reason: "no_polar_identifier_stored" };
}

/* ---------------- paid fulfillment ----------------
 * POST /api/site/register  {license_key, site_url, admin_email?} -> evidence_url
 * POST /api/site/scan-now  {license_key, site_url} -> scan + stored row
 * GET  /api/site/status?license_key&site_url (or POST JSON) -> last
 *      score, drift alert/message, evidence_url for the plugin notice
 * GET  /evidence/:token    dated evidence report (findings history)
 * GET  /evidence/sample    labelled sample from a real public scan
 * POST /api/internal/rescan-all  bearer secret; the VM weekly loop
 *   calls this. Each license is re-validated against Polar first (when
 *   configured); revoked/expired/cancelled sites are deactivated and
 *   not scanned. 0 Cron Triggers.
 */

// Evidence tokens are derived (HMAC) from the license hash + site key
// under a server secret when one is set, so /api/site/status can return
// the same evidence_url register issued, and re-registering no longer
// silently rotates a shared link. Without a secret, register falls back
// to a random token and status honestly reports evidence_url: null.
function evidenceSecret(env) {
  return env.EVIDENCE_TOKEN_SECRET || env.BADGE_SECRET || env.INTERNAL_RESCAN_SECRET || null;
}
async function derivedEvidenceToken(env, licenseHash, siteKey) {
  const secret = evidenceSecret(env);
  if (!secret || !licenseHash || !siteKey) return null;
  return bytesToB64Url(await hmacBytes(enc.encode(secret),
    "evidence-v1." + licenseHash + "." + siteKey));
}

function validEmail(raw) {
  if (typeof raw !== "string") return null;
  const email = raw.trim().toLowerCase();
  if (email.length < 3 || email.length > 254) return null;
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : null;
}

// Drift email to the customer. Sent only when POSTMARK_TOKEN is set and
// an admin/customer email is on file; otherwise skipped and reported as
// skipped — never faked as sent.
async function sendDriftEmail(env, to, siteUrl, drift, score) {
  if (!env.POSTMARK_TOKEN) return { sent: false, skipped: "postmark_not_configured" };
  if (!to) return { sent: false, skipped: "no_customer_email" };
  try {
    const res = await fetch("https://api.postmarkapp.com/email", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        "X-Postmark-Server-Token": env.POSTMARK_TOKEN,
      },
      body: JSON.stringify({
        From: env.POSTMARK_FROM || CONTACT,
        To: to,
        Subject: "AccessProof drift alert: " + siteUrl + " baseline score dropped",
        TextBody:
          "AccessProof weekly re-scan detected drift on " + siteUrl + ".\n\n" +
          drift.message + "\n\n" +
          "Open the evidence pack link saved in your plugin settings for the dated findings, coverage and scan history.\n" +
          "Continuous technical baseline monitoring. Not legal advice or a legal audit.\n" +
          ENTITY + " · " + CONTACT,
        MessageStream: env.POSTMARK_MESSAGE_STREAM || "outbound",
      }),
    });
    if (!res.ok) return { sent: false, skipped: "postmark_http_" + res.status };
    return { sent: true };
  } catch {
    return { sent: false, skipped: "postmark_unreachable" };
  }
}

async function storeScan(env, siteId, siteUrl, result, finalUrl, siteRow = null) {
  const scannedAt = new Date().toISOString();
  let drift = null;
  try {
    const prev = await env.DB.prepare(
      "SELECT score, findings_json FROM scans WHERE site_id = ? ORDER BY scanned_at DESC LIMIT 1"
    ).bind(siteId).first();
    await env.DB.prepare(
      "INSERT INTO scans (site_id, scanned_at, score, coverage_percent, final_url, findings_json, limitations_json) VALUES (?, ?, ?, ?, ?, ?, ?)"
    ).bind(siteId, scannedAt, result.score, result.coverage.coverage_percent,
      finalUrl, JSON.stringify(result.findings), JSON.stringify(result.limitations)).run();
    if (prev) {
      const regressions = [];
      try {
        const prevFindings = JSON.parse(prev.findings_json || "[]");
        for (const f of result.findings) {
          const before = prevFindings.find((p) => p.id === f.id);
          if (before && before.status === "pass" && f.status !== "pass") regressions.push(f.id);
        }
      } catch {}
      const alert = result.score - prev.score <= -10 || regressions.length > 0;
      drift = {
        previous_score: prev.score,
        score_delta: result.score - prev.score,
        regressions,
        alert,
        message: alert
          ? "Baseline score " + prev.score + " -> " + result.score +
            (regressions.length ? "; checks that regressed: " + regressions.join(", ") : "") +
            " (scanned " + scannedAt + ")."
          : null,
      };
    }
    // Persist the drift flag/message on the site row so the plugin can
    // surface it via /api/site/status without re-deriving it. A clean
    // scan clears a previous alert.
    try {
      await env.DB.prepare(
        "UPDATE sites SET last_scan_at = ?, drift_alert = ?, drift_message = ?, drift_at = ? WHERE id = ?"
      ).bind(scannedAt, drift && drift.alert ? 1 : 0,
        drift && drift.alert ? drift.message : null,
        drift && drift.alert ? scannedAt : null, siteId).run();
    } catch {
      await env.DB.prepare("UPDATE sites SET last_scan_at = ? WHERE id = ?")
        .bind(scannedAt, siteId).run();
    }
  } catch {
    return { scannedAt, drift: null, stored: false };
  }
  if (drift && drift.alert) {
    await telegramAlert(env,
      "[ACCESSPROOF] ⚠️ DRIFT " + siteUrl + " score " + drift.previous_score +
      " -> " + result.score +
      (drift.regressions.length ? " regressions: " + drift.regressions.join(", ") : ""));
    const to = (siteRow && (siteRow.admin_email || siteRow.customer_email)) || null;
    drift.email = await sendDriftEmail(env, to, siteUrl, drift, result.score);
  }
  return { scannedAt, drift, stored: true };
}

async function scanSiteAndStore(env, siteId, siteUrl, siteRow = null) {
  const check = validateUrlForFetch(siteUrl);
  if (!check.ok) return { ok: false, error: check.error, httpStatus: 400 };
  const fetched = await fetchHtmlGuarded(check.url);
  if (!fetched.ok) return { ok: false, error: fetched.error, httpStatus: 502 };
  const result = analyzeHtml(fetched.html, siteUrl, { truncated: fetched.truncated });
  let row = siteRow;
  if (!row && env.DB) {
    row = await env.DB.prepare(
      "SELECT s.*, l.customer_email FROM sites s " +
      "LEFT JOIN licenses l ON l.license_hash = s.license_hash WHERE s.id = ?"
    ).bind(siteId).first().catch(() => null);
  }
  const stored = await storeScan(env, siteId, siteUrl, result, fetched.finalUrl, row);
  return { ok: true, result, finalUrl: fetched.finalUrl, ...stored };
}

// Sample evidence pack, generated from a real scan of a public site with
// this analyser and labelled as a sample wherever it appears.
const SAMPLE_EVIDENCE = {
  "site_url": "https://woocommerce.com/",
  "scans": [
    {
      "scanned_at": "2026-12-12T13:01:21.714Z",
      "score": 84,
      "coverage_percent": 75,
      "final_url": "https://woocommerce.com/",
      "findings": [
        {
          "id": "statement",
          "label": "Accessibility statement link",
          "status": "pass",
          "detail": "A statement link was detected on this page (https://woocommerce.com/accessibility/). Its content was not assessed.",
          "weight": 20,
          "earned": 20
        },
        {
          "id": "alt",
          "label": "Image alt text",
          "status": "fail",
          "detail": "64 images sampled: 48 with descriptive alt, 9 of those duplicate another image's alt (7 duplicated text(s)), 0 empty and marked decorative, 16 empty without a decorative marker (counted as missing), 0 filename/generic alt, 0 with no alt attribute.",
          "weight": 30,
          "earned": 18.3
        },
        {
          "id": "headings",
          "label": "Heading structure",
          "status": "pass",
          "detail": "18 headings detected, 1 × H1, 0 skipped level(s), 0 empty heading(s).",
          "weight": 10,
          "earned": 10
        },
        {
          "id": "labels",
          "label": "Form labels",
          "status": "info",
          "detail": "No form fields were detected on this page, so labelling could not be sampled. Checkout fields usually live on a separate page.",
          "weight": 0,
          "earned": 0
        },
        {
          "id": "lang",
          "label": "Page language",
          "status": "pass",
          "detail": "html lang=\"en-US\" was detected.",
          "weight": 5,
          "earned": 5
        },
        {
          "id": "meta",
          "label": "Title & meta basics",
          "status": "pass",
          "detail": "Title detected (\"WooCommerce\"). Meta description detected. Viewport meta detected.",
          "weight": 10,
          "earned": 10
        }
      ],
      "limitations": [
        "One page was fetched as static HTML. JavaScript-rendered content, other pages (including checkout), keyboard flow, focus order, colour contrast and screen-reader behaviour were not assessed.",
        "Findings describe what was detected or not detected in the scanned page. They are a technical baseline signal, not a legal determination.",
        "Empty alt attributes count as missing unless marked decorative with role=\"presentation\" or aria-hidden; whether decorative marking is correct needs human review.",
        "No form fields were sampled on this page, so checkout labelling was not assessed and the score is capped at 90.",
        "The page HTML exceeded 256 KB; only the first part was analysed, so later content was not assessed."
      ]
    }
  ]
};

function evidencePage(origin, nonce, { title, siteUrl, tier, registeredAt, scans, sample }) {
  const latest = scans[0] || null;
  const findingsRows = latest ? latest.findings.map((f) =>
    `<tr><td><span class="tag ${escapeHtml(f.status)}">${escapeHtml(f.status)}</span></td>` +
    `<td>${escapeHtml(f.label)}</td><td>${escapeHtml(f.detail)}</td></tr>`).join("") : "";
  const historyRows = scans.map((s) =>
    `<tr><td>${escapeHtml(s.scanned_at)}</td><td>${escapeHtml(String(s.score))}/100</td>` +
    `<td>${escapeHtml(String(s.coverage_percent))}%</td><td>${escapeHtml(s.final_url || "")}</td></tr>`).join("");
  const limitations = latest && latest.limitations && latest.limitations.length
    ? latest.limitations : [
      "One page was fetched as static HTML. JavaScript-rendered content, other pages (including checkout), keyboard flow, focus order, colour contrast and screen-reader behaviour were not assessed.",
      "Findings describe what was detected or not detected in the scanned page. They are a technical baseline signal, not a legal determination.",
    ];
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)} — AccessProof evidence pack</title>
<style nonce="${nonce}">${pageCss()}</style>
</head>
<body>
<a class="skip" href="#main">Skip to evidence</a>
<header><div class="wrap nav">
<a class="brand" href="/">${SHIELD_SVG}AccessProof <small>evidence pack</small></a>
<nav aria-label="Primary"><a href="/#grader" class="cta-link">Free grader</a></nav>
</div></header>
<main id="main"><div class="wrap" style="padding:48px 20px">
${sample ? `<p class="eyebrow">Sample evidence pack — real scan, public site</p>` : ""}
${sample ? `<p class="hint">Sample scan dated ${escapeHtml(latest ? latest.scanned_at : "")}. The scanned site changes over time, so this sample is refreshed periodically and its score will drift from a fresh scan; run the free grader for current findings. It shows the format of a paid evidence pack: dated findings, coverage and scan history.</p>` : ""}
<h1 style="max-width:none">Dated evidence pack</h1>
<p class="lede">${escapeHtml(siteUrl)}${tier ? " · " + escapeHtml(tier) + " plan" : ""}${registeredAt ? " · registered " + escapeHtml(registeredAt) : ""}</p>
${latest ? `
<div class="grader">
<div class="score-row">
<div class="score">${escapeHtml(String(latest.score))}<small>/100</small></div>
<div class="bar" role="progressbar" aria-label="Latest baseline score" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${escapeHtml(String(latest.score))}"><i style="width:${escapeHtml(String(latest.score))}%"></i></div>
<div class="hint">Latest scan ${escapeHtml(latest.scanned_at)}</div>
</div>
<p class="coverage">Coverage: ${escapeHtml(String(latest.coverage_percent))}% of checks sampled on the latest scan. <span>Scores are capped when alt text or form labels could not be sampled.</span></p>
</div>
<section style="padding:36px 0 0">
<h2>Latest findings</h2>
<div class="table-wrap"><table>
<thead><tr><th scope="col">Status</th><th scope="col">Check</th><th scope="col">Detail</th></tr></thead>
<tbody>${findingsRows}</tbody></table></div>
</section>` : `<p class="sub">No scans have been recorded yet. The first weekly re-scan, or an on-demand scan from the plugin, will appear here with its date, score and coverage.</p>`}
<section style="padding:36px 0 0">
<h2>Scan history</h2>
${scans.length ? `<div class="table-wrap"><table>
<thead><tr><th scope="col">Scanned at (UTC)</th><th scope="col">Score</th><th scope="col">Coverage</th><th scope="col">Final URL</th></tr></thead>
<tbody>${historyRows}</tbody></table></div>` : `<p class="sub">No scans recorded yet.</p>`}
</section>
<section style="padding:36px 0 0">
<h2>Coverage, limitations &amp; manual review</h2>
<ul class="limits">${limitations.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}
<li>Manual-review items automation cannot judge: keyboard flow, focus order and visibility, colour contrast in context, screen-reader experience, and whether decorative image marking is correct.</li>
</ul>
<p class="hint">Generated by AccessProof for WooCommerce · ${ENTITY} · <a href="mailto:${CONTACT}">${CONTACT}</a></p>
<p class="hint">Continuous technical baseline monitoring. Not legal advice or a legal audit.</p>
</section>
</div></main>
${footerHtml()}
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
function htmlPage(body, nonce, status = 200, extra = {}) {
  // Nonce-bearing pages are never shared-cached: a cached page would
  // reuse a known CSP nonce.
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      ...securityHeaders(nonce),
      ...extra,
    },
  });
}
function newNonce() {
  return bytesToB64(crypto.getRandomValues(new Uint8Array(16)));
}

async function readJsonBody(request, maxBytes = 8192) {
  const raw = await request.text();
  if (raw.length > maxBytes) return { error: "body_too_large" };
  try { return { value: JSON.parse(raw || "{}") }; }
  catch { return { error: "invalid_json" }; }
}

function requireJsonContentType(request) {
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  return ct.startsWith("application/json");
}

// The public grader is a same-origin browser feature. Cross-site posts
// (which would spend visitors' rate budget and aim the scanner) are
// rejected: Origin must be same-origin, or Referer if Origin is absent.
function requireSameOrigin(request, url) {
  const origin = request.headers.get("origin");
  if (origin) return origin === url.origin;
  const referer = request.headers.get("referer");
  if (referer) {
    try { return new URL(referer).origin === url.origin; } catch { return false; }
  }
  return false;
}

async function handleScan(request, env, ctx, url) {
  if (!requireJsonContentType(request)) return json({ error: "content_type_not_allowed" }, 415);
  if (!requireSameOrigin(request, url)) return json({ error: "origin_not_allowed" }, 403);
  // D1-backed counters when DB is bound (per IP hash here, per target
  // host below), Cache API fallback otherwise. 0 KV writes.
  const rl = await rateLimit(request, "scan", SCAN_RATE_LIMIT, { env });
  if (!rl.allowed) return json({ error: "rate_limited", retry_after_seconds: 3600 }, 429, { "Retry-After": "3600" });
  const { value, error } = await readJsonBody(request);
  if (error) return json({ error }, 400);
  const check = validateUrlForFetch(value && value.url);
  if (!check.ok) return json({ error: check.error }, 400);

  const secretFp = env.BADGE_SECRET ? (await sha256Hex(env.BADGE_SECRET)).slice(0, 8) : "nosecret";
  const cacheKey = check.url.toString() + "|v3|" + secretFp;
  const cached = await scanCacheGet(cacheKey);
  if (cached) {
    if (cached.error) return json({ error: cached.error, cached: true }, 502);
    return json({ ...cached, cached: true });
  }

  const hostRl = await rateLimit(request, "scan-host", SCAN_HOST_RATE_LIMIT,
    { env, identity: check.url.hostname.toLowerCase().replace(/^www\./, "") });
  if (!hostRl.allowed) return json({ error: "rate_limited", retry_after_seconds: 3600 }, 429, { "Retry-After": "3600" });

  const fetched = await fetchHtmlGuarded(check.url);
  if (!fetched.ok) {
    // Cache failures briefly so repeat posts cannot hammer a dead or
    // hostile target through us.
    const putFail = scanCachePut(cacheKey, { error: fetched.error }, SCAN_FAILURE_CACHE_TTL_S);
    if (ctx && ctx.waitUntil) ctx.waitUntil(putFail); else await putFail;
    return json({ error: fetched.error }, 502);
  }

  const result = analyzeHtml(fetched.html, check.url.toString(), { truncated: fetched.truncated });
  const badge = await signedBadge(env, result, fetched.finalUrl);
  const payload = {
    ...result,
    final_url: fetched.finalUrl,
    scanned_at: new Date().toISOString(),
    cached: false,
    badge_url: badge ? badge.url : null,
    badge_score: badge ? badge.score : null,
    badge_capped: badge ? badge.capped : null,
  };
  const put = scanCachePut(cacheKey, payload);
  if (ctx && ctx.waitUntil) ctx.waitUntil(put); else await put;
  return json(payload);
}

async function handleLicenseValidate(request, env) {
  if (!requireJsonContentType(request)) return json({ valid: false, reason: "content_type_not_allowed" }, 415);
  const rl = await rateLimit(request, "license", LICENSE_RATE_LIMIT, { env });
  if (!rl.allowed) return json({ valid: false, reason: "rate_limited", message: licenseReasonMessage("rate_limited") }, 429, { "Retry-After": "3600" });
  const { value, error } = await readJsonBody(request);
  if (error) return json({ valid: false, reason: error }, 400);
  const key = licenseKeyFrom(value);
  if (!key || key.length > 512) return json({ valid: false, reason: "missing_key", message: licenseReasonMessage("missing_key") }, 400);
  const keyRl = await rateLimit(request, "license-key", LICENSE_RATE_LIMIT,
    { env, identity: await sha256Hex(key) });
  if (!keyRl.allowed) return json({ valid: false, reason: "rate_limited", message: licenseReasonMessage("rate_limited") }, 429, { "Retry-After": "3600" });
  const result = await validateLicense(env, key, value && value.site_url);
  const { httpStatus, site_id, licenseHash, site, customer_email, ...body } = result;
  return json(body, httpStatus || 200);
}

function licenseFailure(result) {
  return json({
    error: result.reason,
    reason: result.reason,
    message: result.message || licenseReasonMessage(result.reason),
    tier: result.tier || null,
  }, result.httpStatus || 403);
}

async function handleSiteRegister(request, env, url) {
  if (!requireJsonContentType(request)) return json({ error: "content_type_not_allowed" }, 415);
  const rl = await rateLimit(request, "register", LICENSE_RATE_LIMIT, { env });
  if (!rl.allowed) return json({ error: "rate_limited", reason: "rate_limited" }, 429, { "Retry-After": "3600" });
  const { value, error } = await readJsonBody(request);
  if (error) return json({ error }, 400);
  const key = licenseKeyFrom(value);
  if (!key || key.length > 512) return json({ error: "missing_key", reason: "missing_key", message: licenseReasonMessage("missing_key") }, 400);
  const adminEmailRaw = value && (value.admin_email || value.adminEmail);
  const adminEmail = adminEmailRaw ? validEmail(adminEmailRaw) : null;
  if (adminEmailRaw && !adminEmail) {
    return json({ error: "invalid_admin_email", reason: "invalid_admin_email",
      message: "admin_email does not look like a valid email address; drift alerts cannot be sent to it." }, 400);
  }
  const result = await validateLicense(env, key, value && value.site_url);
  if (!result.valid) return licenseFailure(result);
  // Evidence token: derived deterministically when a server secret is
  // set, so re-registering returns the SAME evidence_url instead of
  // silently rotating a link the merchant already shared, and
  // /api/site/status can return it too. Random fallback otherwise.
  const derived = await derivedEvidenceToken(env, result.licenseHash, result.site.siteKey);
  const token = derived || randomToken();
  try {
    await env.DB.prepare("UPDATE sites SET evidence_token_hash = ?, site_url = ? WHERE id = ?")
      .bind(await sha256Hex(token), result.site_url, result.site_id).run();
    if (adminEmail) {
      await ensureSchema(env);
      await env.DB.prepare("UPDATE sites SET admin_email = ? WHERE id = ?")
        .bind(adminEmail, result.site_id).run().catch(() => {});
    }
  } catch {
    return json({ error: "storage_error", reason: "storage_error", message: licenseReasonMessage("storage_error") }, 503);
  }
  return json({
    ok: true,
    tier: result.tier,
    site_url: result.site_url,
    sites_allowed: result.sites_allowed,
    admin_email_stored: Boolean(adminEmail),
    evidence_url: url.origin + "/evidence/" + token,
    evidence_url_stable: Boolean(derived),
    scan_now_url: url.origin + "/api/site/scan-now",
    status_url: url.origin + "/api/site/status",
    next_steps: [
      derived
        ? "Save the evidence_url in the plugin settings; re-registering the same license and store returns the same link."
        : "Save the evidence_url somewhere safe; re-registering rotates it.",
      "Weekly re-scans run automatically; POST /api/site/scan-now with your license key and site_url for an on-demand scan.",
      "GET /api/site/status with your license key and site_url returns the last score, any drift alert and the evidence_url for the wp-admin notice.",
      "Keep the license key in the plugin settings so validation stays bound to this store.",
    ],
  });
}

async function handleSiteScanNow(request, env) {
  if (!requireJsonContentType(request)) return json({ error: "content_type_not_allowed" }, 415);
  const rl = await rateLimit(request, "scan-now", LICENSE_RATE_LIMIT, { env });
  if (!rl.allowed) return json({ error: "rate_limited", reason: "rate_limited" }, 429, { "Retry-After": "3600" });
  const { value, error } = await readJsonBody(request);
  if (error) return json({ error }, 400);
  const key = licenseKeyFrom(value);
  if (!key || key.length > 512) return json({ error: "missing_key", reason: "missing_key", message: licenseReasonMessage("missing_key") }, 400);
  const keyRl = await rateLimit(request, "scan-now-key", 30,
    { env, identity: await sha256Hex(key), windowSec: 86400 });
  if (!keyRl.allowed) return json({ error: "rate_limited", reason: "rate_limited", retry_after_seconds: 86400 }, 429, { "Retry-After": "86400" });
  const result = await validateLicense(env, key, value && value.site_url);
  if (!result.valid) return licenseFailure(result);
  const scanned = await scanSiteAndStore(env, result.site_id, result.site_url);
  if (!scanned.ok) return json({ error: scanned.error }, scanned.httpStatus || 502);
  const badge = await signedBadge(env, scanned.result, scanned.finalUrl);
  return json({
    ok: true,
    tier: result.tier,
    site_url: result.site_url,
    final_url: scanned.finalUrl,
    scanned_at: scanned.scannedAt,
    stored: scanned.stored,
    drift: scanned.drift,
    ...scanned.result,
    badge_url: badge ? badge.url : null,
    badge_score: badge ? badge.score : null,
    badge_capped: badge ? badge.capped : null,
  });
}

// GET /api/site/status?license_key=...&site_url=...  (POST JSON also
// accepted, preferred so the key stays out of URLs/logs). Returns the
// last score, persisted drift alert/message and the evidence_url so
// the plugin can show an admin notice without storing the token link
// being the only copy. Possession of the license key is the auth; a
// deactivated site still reports its last state with active:false.
async function handleSiteStatus(request, env, url) {
  const rl = await rateLimit(request, "site-status", LICENSE_RATE_LIMIT, { env });
  if (!rl.allowed) return json({ error: "rate_limited", reason: "rate_limited" }, 429, { "Retry-After": "3600" });
  let key = "", siteUrlRaw = "";
  if (request.method.toUpperCase() === "POST") {
    if (!requireJsonContentType(request)) return json({ error: "content_type_not_allowed" }, 415);
    const { value, error } = await readJsonBody(request);
    if (error) return json({ error }, 400);
    key = licenseKeyFrom(value);
    siteUrlRaw = (value && value.site_url) || "";
  } else {
    const auth = request.headers.get("authorization") || "";
    key = (request.headers.get("x-accessproof-license") ||
      (auth.startsWith("Bearer ") ? auth.slice(7) : "") ||
      url.searchParams.get("license_key") || url.searchParams.get("key") || "").trim();
    siteUrlRaw = url.searchParams.get("site_url") || "";
  }
  if (!key || key.length > 512) {
    return json({ error: "missing_key", reason: "missing_key", message: licenseReasonMessage("missing_key") }, 400);
  }
  const site = normalizeSiteUrl(siteUrlRaw);
  if (!site) {
    const reason = siteUrlRaw ? "invalid_site_url" : "site_url_required";
    return json({ error: reason, reason, message: licenseReasonMessage(reason) }, 400);
  }
  if (!env.DB) {
    return json({ error: "storage_not_configured", reason: "storage_not_configured",
      message: licenseReasonMessage("storage_not_configured") }, 503);
  }
  await ensureSchema(env);
  const licenseHash = await sha256Hex(key);
  let row = null;
  try {
    row = await env.DB.prepare(
      "SELECT s.*, l.tier, l.customer_email FROM sites s " +
      "LEFT JOIN licenses l ON l.license_hash = s.license_hash " +
      "WHERE s.license_hash = ? AND s.site_host = ?"
    ).bind(licenseHash, site.siteKey).first();
    if (!row) {
      row = await env.DB.prepare(
        "SELECT s.*, l.tier, l.customer_email FROM sites s " +
        "LEFT JOIN licenses l ON l.license_hash = s.license_hash " +
        "WHERE s.license_hash = ? AND s.site_host = ?"
      ).bind(licenseHash, ("www." + site.siteKey).slice(0, 300)).first();
    }
  } catch {
    return json({ error: "storage_error", reason: "storage_error" }, 503);
  }
  if (!row) {
    // Surface the distinct license reason (cap, unknown benefit, ...)
    // instead of a bare not-found, without consuming an activation.
    const check = await validateLicense(env, key, siteUrlRaw, { activate: false });
    if (!check.valid) return licenseFailure(check);
    return json({ error: "site_not_registered", reason: "site_not_registered",
      message: licenseReasonMessage("site_not_registered") }, 404);
  }
  let lastScan = null;
  try {
    lastScan = await env.DB.prepare(
      "SELECT scanned_at, score, coverage_percent, final_url FROM scans " +
      "WHERE site_id = ? ORDER BY scanned_at DESC LIMIT 1"
    ).bind(row.id).first();
  } catch { /* status still reports registration state */ }
  // Evidence URL only when the derived token matches what is stored;
  // a legacy random token cannot be reconstructed and is reported null.
  let evidenceUrl = null;
  const derived = await derivedEvidenceToken(env, licenseHash, site.siteKey);
  if (derived && row.evidence_token_hash &&
      timingSafeEqual(await sha256Hex(derived), row.evidence_token_hash)) {
    evidenceUrl = url.origin + "/evidence/" + derived;
  }
  const driftAlert = row.drift_alert === 1 || row.drift_alert === true;
  return json({
    ok: true,
    tier: row.tier || null,
    site_url: row.site_url,
    active: row.active === 1,
    deactivation_reason: row.deactivation_reason || null,
    registered_at: row.created_at || null,
    last_score: lastScan ? lastScan.score : null,
    last_coverage_percent: lastScan ? lastScan.coverage_percent : null,
    last_scan_at: lastScan ? lastScan.scanned_at : (row.last_scan_at || null),
    drift_alert: driftAlert,
    drift_message: driftAlert ? (row.drift_message || null) : null,
    drift_at: driftAlert ? (row.drift_at || null) : null,
    drift: driftAlert
      ? { alert: true, message: row.drift_message || null, at: row.drift_at || null }
      : { alert: false, message: null, at: null },
    evidence_url: evidenceUrl,
    admin_email_stored: Boolean(row.admin_email || row.customer_email),
  });
}

async function handleInternalRescan(request, env) {
  if (!env.INTERNAL_RESCAN_SECRET) return json({ error: "not_configured" }, 503);
  const auth = request.headers.get("authorization") || "";
  const presented = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!presented || !timingSafeEqual(presented, env.INTERNAL_RESCAN_SECRET)) {
    return json({ error: "unauthorized" }, 401);
  }
  if (!env.DB) return json({ error: "storage_not_configured" }, 503);
  let limit = 20;
  try {
    const body = await request.json();
    if (body && Number.isInteger(body.limit)) limit = Math.max(1, Math.min(50, body.limit));
  } catch { /* empty body is fine */ }
  await ensureSchema(env);
  // Opportunistic rate-counter cleanup (expired fixed windows).
  try {
    await env.DB.prepare("DELETE FROM rate_counters WHERE window_end < ?")
      .bind(Math.floor(Date.now() / 1000)).run();
  } catch { /* pre-migration */ }
  let sites;
  try {
    const rows = await env.DB.prepare(
      "SELECT s.*, l.tier, l.polar_license_id, l.customer_id, l.customer_email, l.subscription_id " +
      "FROM sites s LEFT JOIN licenses l ON l.license_hash = s.license_hash " +
      "WHERE s.active = 1 ORDER BY COALESCE(s.last_scan_at, s.created_at) ASC LIMIT ?"
    ).bind(limit).all();
    sites = rows && rows.results ? rows.results : [];
  } catch {
    try {
      const rows = await env.DB.prepare(
        "SELECT id, site_url, site_host, license_hash FROM sites WHERE active = 1 " +
        "ORDER BY COALESCE(last_scan_at, created_at) ASC LIMIT ?"
      ).bind(limit).all();
      sites = rows && rows.results ? rows.results : [];
    } catch {
      return json({ error: "storage_error" }, 503);
    }
  }
  // Re-validate each distinct license against Polar before scanning it.
  const verdicts = new Map();
  for (const site of sites) {
    if (!verdicts.has(site.license_hash)) {
      verdicts.set(site.license_hash, await revalidateLicense(env, {
        tier: site.tier || "store",
        polar_license_id: site.polar_license_id || null,
        subscription_id: site.subscription_id || null,
      }));
    }
  }
  const results = [];
  const deactivated = [];
  const keptPerLicense = new Map();
  for (const site of sites) {
    const verdict = verdicts.get(site.license_hash);
    if (verdict.state === "revoked" || verdict.state === "expired" || verdict.state === "cancelled") {
      const n = await deactivateLicense(env, site.license_hash, verdict.reason || verdict.state);
      deactivated.push({ site_url: site.site_url, reason: verdict.reason || verdict.state, sites_deactivated: n });
      results.push({ site_url: site.site_url, ok: false, deactivated: true,
        error: "license_" + verdict.state, reason: verdict.reason || verdict.state });
      continue;
    }
    // Tier downgrade (e.g. Agency -> Store): keep the oldest sites up
    // to the new cap, deactivate the excess instead of monitoring free.
    const originalTier = site.tier;
    if (verdict.state === "valid" && verdict.tier && verdict.tier !== site.tier) {
      try {
        await env.DB.prepare("UPDATE licenses SET tier = ?, updated_at = ? WHERE license_hash = ?")
          .bind(verdict.tier, new Date().toISOString(), site.license_hash).run();
      } catch { /* keep stored tier */ }
      site.tier = verdict.tier;
    }
    const cap = TIER_SITE_CAPS[site.tier] || 1;
    const kept = keptPerLicense.get(site.license_hash) || 0;
    const downgraded = verdict.state === "valid" && verdict.tier &&
      (TIER_SITE_CAPS[verdict.tier] || 1) < (TIER_SITE_CAPS[originalTier] || 1);
    if (downgraded && kept >= cap) {
      await deactivateSites(env, "id = ?", [site.id], "tier_downgrade_over_cap");
      deactivated.push({ site_url: site.site_url, reason: "tier_downgrade_over_cap", sites_deactivated: 1 });
      results.push({ site_url: site.site_url, ok: false, deactivated: true,
        error: "tier_downgrade_over_cap", reason: "tier_downgrade_over_cap" });
      continue;
    }
    keptPerLicense.set(site.license_hash, kept + 1);
    const scanned = await scanSiteAndStore(env, site.id, site.site_url, site);
    results.push(scanned.ok
      ? { site_url: site.site_url, ok: true, score: scanned.result.score, drift: scanned.drift,
          revalidation: verdict.state, revalidation_reason: verdict.reason || null }
      : { site_url: site.site_url, ok: false, error: scanned.error,
          revalidation: verdict.state, revalidation_reason: verdict.reason || null });
  }
  return json({
    ok: true,
    scanned: results.filter((r) => r.ok).length,
    deactivated,
    results,
  });
}

async function handleEvidence(request, env, url, token) {
  const nonce = newNonce();
  if (token === "sample") {
    if (!SAMPLE_EVIDENCE) return json({ error: "not_found" }, 404);
    return htmlPage(evidencePage(url.origin, nonce, {
      title: "Sample evidence pack",
      siteUrl: SAMPLE_EVIDENCE.site_url + " (sample — public site, not a customer store)",
      tier: null,
      registeredAt: null,
      scans: SAMPLE_EVIDENCE.scans,
      sample: true,
    }), nonce, 200, { "Referrer-Policy": "no-referrer" });
  }
  if (!env.DB) return json({ error: "storage_not_configured" }, 503);
  const rl = await rateLimit(request, "evidence", 60, { env });
  if (!rl.allowed) return json({ error: "rate_limited" }, 429, { "Retry-After": "3600" });
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(token)) return json({ error: "not_found" }, 404);
  let site;
  try {
    site = await env.DB.prepare(
      "SELECT s.id, s.site_url, s.site_host, s.created_at, s.last_scan_at, l.tier " +
      "FROM sites s JOIN licenses l ON l.license_hash = s.license_hash " +
      "WHERE s.evidence_token_hash = ?"
    ).bind(await sha256Hex(token)).first();
  } catch {
    return json({ error: "storage_error" }, 503);
  }
  if (!site) return json({ error: "not_found" }, 404);
  let scans = [];
  try {
    const rows = await env.DB.prepare(
      "SELECT scanned_at, score, coverage_percent, final_url, findings_json, limitations_json " +
      "FROM scans WHERE site_id = ? ORDER BY scanned_at DESC LIMIT 52"
    ).bind(site.id).all();
    scans = (rows && rows.results ? rows.results : []).map((r) => ({
      scanned_at: r.scanned_at,
      score: r.score,
      coverage_percent: r.coverage_percent,
      final_url: r.final_url,
      findings: safeJsonArray(r.findings_json),
      limitations: safeJsonArray(r.limitations_json),
    }));
  } catch {
    return json({ error: "storage_error" }, 503);
  }
  return htmlPage(evidencePage(url.origin, nonce, {
    title: "Evidence pack",
    siteUrl: site.site_url,
    tier: site.tier,
    registeredAt: site.created_at,
    scans,
    sample: false,
  }), nonce, 200, { "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex, nofollow" });
}

function safeJsonArray(raw) {
  try {
    const v = JSON.parse(raw || "[]");
    return Array.isArray(v) ? v : [];
  } catch { return []; }
}

const DEACTIVATING_WEBHOOK_TYPES = new Map([
  ["subscription.canceled", "subscription_canceled"],
  ["subscription.cancelled", "subscription_canceled"],
  ["subscription.revoked", "subscription_revoked"],
  ["order.refunded", "order_refunded"],
  ["license_key.revoked", "license_revoked"],
  ["license_key.disabled", "license_revoked"],
]);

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
  const eventId = request.headers.get("webhook-id") || "";
  if (await markEventSeen(env, eventId, type)) return json({ ok: true, duplicate: true });

  // Cancellation / revocation / refund stops monitoring (Terms), while
  // evidence pages stay readable. Sites are matched by the Polar
  // customer id/email, subscription id or license id captured at
  // validation/registration; unmatched events deactivate nothing and
  // say so (deactivated: 0) — weekly re-validation is the backstop.
  if (DEACTIVATING_WEBHOOK_TYPES.has(type)) {
    const customer = data.customer || {};
    const deactivated = await deactivateByCustomer(env, {
      customerId: data.customer_id || customer.id || null,
      customerEmail: (data.customer_email || customer.email || data.email || "")
        .toString().trim().toLowerCase() || null,
      subscriptionId: type.startsWith("subscription.")
        ? (data.id || data.subscription_id || null)
        : (data.subscription_id || null),
      polarLicenseId: type.startsWith("license_key.")
        ? (data.id || data.license_key_id || null)
        : (data.license_key_id || null),
    }, DEACTIVATING_WEBHOOK_TYPES.get(type));
    const alert = telegramAlert(env,
      "[ACCESSPROOF] ⛔ " + type + " — monitoring deactivated for " +
      deactivated + " site(s)");
    if (ctx && ctx.waitUntil) ctx.waitUntil(alert); else await alert;
    return json({ ok: true, deactivated });
  }

  if (type === "order.created" || type === "subscription.created") {
    const amount = typeof data.amount === "number" ? data.amount
      : typeof data.total_amount === "number" ? data.total_amount : null;
    const currency = String(data.currency || "usd").toUpperCase();
    const product = (data.product && data.product.name) || data.product_name || "AccessProof";
    const alert = telegramAlert(env,
      "[ACCESSPROOF] 💸 SALE " + type + " — " + String(product).slice(0, 80) +
      (amount !== null ? " " + currency + " " + (amount / 100).toFixed(2) : ""));
    if (ctx && ctx.waitUntil) ctx.waitUntil(alert); else await alert;
  }
  return json({ ok: true });
}

const HEAD_PATHS = new Set([
  "/", "/terms", "/privacy", "/refunds", "/health", "/llms.txt",
  "/eaa-checker", "/woocommerce-accessibility",
  "/accessibility-statement-generator",
  "/robots.txt", "/sitemap.xml", "/favicon.ico", "/og.svg",
  "/evidence/sample", "/badge.svg",
]);

export async function handleRequest(request, env = {}, ctx = null) {
  // HEAD on landing/legal/meta routes: same status and headers as GET,
  // empty body, so link checkers and uptime monitors do not report the
  // legal pages as missing.
  if (request.method.toUpperCase() === "HEAD") {
    const path = new URL(request.url).pathname;
    if (!HEAD_PATHS.has(path)) return json({ error: "not_found" }, 404);
    const getRequest = new Request(request.url, { method: "GET", headers: request.headers });
    const res = await routeRequest(getRequest, env, ctx);
    return new Response(null, { status: res.status, headers: res.headers });
  }
  return routeRequest(request, env, ctx);
}

async function routeRequest(request, env = {}, ctx = null) {
  const url = new URL(request.url);
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const origin = url.origin;

  if (path === "/" && method === "GET") {
    const nonce = newNonce();
    return htmlPage(landingHtml(origin, nonce), nonce);
  }
  if (SEO_PAGES[path] && method === "GET") {
    const nonce = newNonce();
    return htmlPage(seoPageHtml(origin, nonce, path), nonce);
  }
  if (path === "/terms" && method === "GET") {
    const nonce = newNonce();
    return htmlPage(legalPage(origin, nonce, "Terms of service", termsHtml()), nonce);
  }
  if (path === "/privacy" && method === "GET") {
    const nonce = newNonce();
    return htmlPage(legalPage(origin, nonce, "Privacy policy", privacyHtml()), nonce);
  }
  if (path === "/refunds" && method === "GET") {
    const nonce = newNonce();
    return htmlPage(legalPage(origin, nonce, "Refund policy", refundsHtml()), nonce);
  }
  if (path === "/health" && method === "GET") {
    // Deliberately minimal: no configuration state for unauthenticated
    // callers to probe.
    return json({ ok: true, version: VERSION });
  }
  if (path === "/api/scan") {
    if (method !== "POST") return json({ error: "method_not_allowed" }, 405, { Allow: "POST" });
    return handleScan(request, env, ctx, url);
  }
  if (path === "/api/license/validate") {
    if (method !== "POST") return json({ valid: false, reason: "method_not_allowed" }, 405, { Allow: "POST" });
    return handleLicenseValidate(request, env);
  }
  if (path === "/api/site/register") {
    if (method !== "POST") return json({ error: "method_not_allowed" }, 405, { Allow: "POST" });
    return handleSiteRegister(request, env, url);
  }
  if (path === "/api/site/scan-now") {
    if (method !== "POST") return json({ error: "method_not_allowed" }, 405, { Allow: "POST" });
    return handleSiteScanNow(request, env);
  }
  if (path === "/api/site/status") {
    if (method !== "GET" && method !== "POST") {
      return json({ error: "method_not_allowed" }, 405, { Allow: "GET, POST" });
    }
    return handleSiteStatus(request, env, url);
  }
  if (path === "/api/internal/rescan-all") {
    if (method !== "POST") return json({ error: "method_not_allowed" }, 405, { Allow: "POST" });
    return handleInternalRescan(request, env);
  }
  if (path.startsWith("/evidence/") && method === "GET") {
    const token = decodeURIComponent(path.slice("/evidence/".length));
    if (!token || token.includes("/")) return json({ error: "not_found" }, 404);
    return handleEvidence(request, env, url, token);
  }
  if (path === "/webhooks/polar") {
    if (method !== "POST") return json({ error: "method_not_allowed" }, 405, { Allow: "POST" });
    return handlePolarWebhook(request, env, ctx);
  }
  if (path === "/badge.svg" && method === "GET") {
    if (!env.BADGE_SECRET) return json({ error: "badge_not_configured" }, 503);
    const params = validBadgeParams(
      url.searchParams.get("score"), url.searchParams.get("date"),
      url.searchParams.get("host"), url.searchParams.get("cov"));
    if (!params) return json({ error: "invalid_badge_params" }, 400);
    const expected = await signBadgeParams(env, params);
    const presented = url.searchParams.get("sig") || "";
    if (!presented || !timingSafeEqual(presented, expected)) {
      return json({ error: "invalid_badge_signature" }, 403);
    }
    return text(badgeSvg(params.score, params.date, params.host, params.cov),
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
      "- [Home and free grader](" + origin + "/): zero-login URL check with detected/not-detected findings, coverage and limitations. Scores are capped when alt text or form labels could not be sampled.",
      "- [Pricing](" + origin + "/#pricing): Store $29/month ($290/year), Agency $79/month for 5 stores ($790/year). Free plugin and grader. Paid plans are in founding-pilot stage.",
      "- [Sample evidence pack](" + origin + "/evidence/sample)",
      "- [Terms](" + origin + "/terms) · [Privacy](" + origin + "/privacy) · [Refunds](" + origin + "/refunds)",
      "- [EAA checker guide](" + origin + "/eaa-checker): what a technical EAA baseline check can and cannot establish.",
      "- [WooCommerce accessibility guide](" + origin + "/woocommerce-accessibility): catalog alt-text failure classes, checkout labels, manual checks.",
      "- [Accessibility statement generator guide](" + origin + "/accessibility-statement-generator): honest statement structure from actual findings.",
      "- [FAQ](" + origin + "/#faq)",
      "",
      "## API",
      "- POST /api/scan {\"url\": \"https://example.com/\"} — deterministic one-page baseline check (same-origin browser use).",
      "- Evidence packs contain dated findings, coverage and scan history, with limitations and manual-review items.",
      "- GET /health — service status.",
      "",
      "Contact: " + CONTACT + " · " + ENTITY + ".",
      "",
    ].join("\n"), "text/plain; charset=utf-8");
  }
  if (path === "/robots.txt" && method === "GET") {
    return text("User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /webhooks/\nDisallow: /evidence/\nSitemap: " + origin + "/sitemap.xml\n",
      "text/plain; charset=utf-8");
  }
  if (path === "/sitemap.xml" && method === "GET") {
    const today = new Date().toISOString().slice(0, 10);
    const pages = ["/", "/eaa-checker", "/woocommerce-accessibility",
      "/accessibility-statement-generator", "/terms", "/privacy",
      "/refunds", "/evidence/sample"];
    return text('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
      pages.map((p) => "  <url><loc>" + origin + p + "</loc><lastmod>" + today + "</lastmod></url>").join("\n") +
      "\n</urlset>\n", "application/xml; charset=utf-8");
  }
  if (path === "/favicon.ico" && method === "GET") {
    return text(FAVICON_SVG, "image/svg+xml; charset=utf-8");
  }
  if (path === "/og.svg" && method === "GET") {
    return text(OG_SVG, "image/svg+xml; charset=utf-8", 200, "public, max-age=86400");
  }
  return json({ error: "not_found" }, 404);
}

export default {
  fetch(request, env, ctx) {
    return handleRequest(request, env || {}, ctx || null).catch(() =>
      json({ error: "internal_error" }, 500));
  },
};
