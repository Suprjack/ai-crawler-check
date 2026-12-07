#!/usr/bin/env node
/**
 * Tests for src/robots-ia.ts — domain input, private-address detection, robots.txt
 * reading, verdicts, rate limit. Run with `npm test`. No network: that is the point.
 *
 * WHY THIS FILE EXISTS: the check calls hosts chosen by strangers when it runs behind a
 * web form, so what stands between the form and `http://169.254.169.254/` is a few
 * functions. They get a test made of the attacks, not of the happy path. Three measured
 * bugs of the original Python control are pinned here (header case, empty User-agent
 * groups, a reference "browser" that is refused too).
 *
 * Zero dependencies: Node runs the TypeScript source directly.
 */

import assert from "node:assert/strict";
import {
  BOTS,
  BROWSER_UA,
  addressesArePublic,
  classifyBot,
  createRateLimiter,
  detectCloudflare,
  edgeLabel,
  isChallenge,
  isMeasurable,
  isPrivateIp,
  normalizeDomain,
  parseRobots,
} from "../src/robots-ia.ts";

let passed = 0;
let failed = 0;
const t = (name, fn) => {
  try {
    fn();
    passed++;
    console.log(`ok    ${name}`);
  } catch (err) {
    failed++;
    console.error(`FAIL  ${name}\n      ${err.message}`);
  }
};

const NAMES = BOTS.map(([n]) => n);

/* ------------------------------------------------------------------ bots ---- */

t("the 8 bots, in order, with the original user-agents", () => {
  assert.deepEqual(NAMES, [
    "GPTBot", "OAI-SearchBot", "PerplexityBot", "Google-Extended",
    "ClaudeBot", "Claude-SearchBot", "Bingbot", "Applebot-Extended",
  ]);
  const ua = Object.fromEntries(BOTS);
  assert.equal(ua["GPTBot"], "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot");
  assert.equal(ua["Google-Extended"], "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)");
  assert.equal(ua["Bingbot"], "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)");
  assert.ok(BROWSER_UA.includes("Chrome/140.0"));
});

/* ------------------------------------------------------ domain normalising ---- */

t("a plain domain is accepted, www. kept exactly as typed", () => {
  assert.deepEqual(normalizeDomain("exemple.com"), { ok: true, host: "exemple.com" });
  assert.deepEqual(normalizeDomain("www.exemple.com"), { ok: true, host: "www.exemple.com" });
  assert.deepEqual(normalizeDomain("monsite.ma"), { ok: true, host: "monsite.ma" });
});

t("scheme, path, query, fragment, case and trailing dot are stripped", () => {
  assert.deepEqual(normalizeDomain("  HTTPS://WWW.Exemple.COM/page?x=1#top "), { ok: true, host: "www.exemple.com" });
  assert.deepEqual(normalizeDomain("http://exemple.com."), { ok: true, host: "exemple.com" });
  assert.deepEqual(normalizeDomain("exemple.com/"), { ok: true, host: "exemple.com" });
});

t("an internationalised name becomes punycode", () => {
  const r = normalizeDomain("marché.ma");
  assert.equal(r.ok, true);
  assert.equal(r.host, "xn--march-fsa.ma");
});

t("hostile input: IP literals in every notation are refused", () => {
  for (const bad of [
    "http://127.0.0.1", "127.0.0.1", "169.254.169.254", "http://169.254.169.254/latest/meta-data/",
    "10.0.0.1", "192.168.1.1", "0.0.0.0", "2130706433", "0x7f.0.0.1", "127.1", "0177.0.0.1",
    "[::1]", "http://[::1]/", "::1", "[fe80::1]", "::ffff:127.0.0.1",
  ]) {
    const r = normalizeDomain(bad);
    assert.equal(r.ok, false, `${bad} must be refused`);
  }
  assert.equal(normalizeDomain("169.254.169.254").reason, "ip");
  assert.equal(normalizeDomain("[::1]").reason, "ip");
});

t("hostile input: localhost and private-network names are refused", () => {
  for (const bad of ["localhost", "http://localhost/", "foo.localhost", "printer.local", "db.internal", "router.lan", "x.localdomain", "a.test", "a.invalid"]) {
    assert.equal(normalizeDomain(bad).ok, false, `${bad} must be refused`);
  }
  assert.equal(normalizeDomain("localhost").reason, "local");
});

t("hostile input: ports and userinfo are refused", () => {
  assert.deepEqual(normalizeDomain("exemple.com:22"), { ok: false, reason: "port" });
  assert.deepEqual(normalizeDomain("http://exemple.com:8080/"), { ok: false, reason: "port" });
  // The classic: the browser would go to evil.com.
  assert.equal(normalizeDomain("http://good.com@evil.com").ok, false);
  assert.equal(normalizeDomain("user:pass@exemple.com").ok, false);
});

t("hostile input: no TLD, empty, wrong scheme, wrong type, too long", () => {
  assert.equal(normalizeDomain("exemple").ok, false);
  assert.equal(normalizeDomain("").reason, "empty");
  assert.equal(normalizeDomain("   ").reason, "empty");
  assert.equal(normalizeDomain("ftp://exemple.com").ok, false);
  assert.equal(normalizeDomain("file:///etc/passwd").ok, false);
  assert.equal(normalizeDomain("javascript:alert(1)").ok, false);
  assert.equal(normalizeDomain(null).ok, false);
  assert.equal(normalizeDomain({ toString: () => "exemple.com" }).ok, false);
  assert.equal(normalizeDomain(42).ok, false);
  assert.equal(normalizeDomain("a".repeat(64) + ".com").reason, "too_long");
  const long = Array(5).fill("a".repeat(60)).join(".") + ".com"; // > 253
  assert.equal(normalizeDomain(long).reason, "too_long");
  assert.equal(normalizeDomain("x".repeat(5000)).reason, "too_long");
});

t("hostile input: separators and odd characters never reach the host", () => {
  assert.equal(normalizeDomain("exemple.com\\@evil.com").host, "exemple.com");
  assert.equal(normalizeDomain("exem ple.com").ok, false);
  assert.equal(normalizeDomain("exemple..com").ok, false);
  assert.equal(normalizeDomain("-exemple.com").ok, false);
  assert.equal(normalizeDomain("exemple.com\n127.0.0.1").ok, false);
});

/* ------------------------------------------------------------ IP addresses ---- */

t("private and reserved IPv4 ranges are detected", () => {
  for (const ip of [
    "10.0.0.1", "10.255.255.255", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.254",
    "127.0.0.1", "127.255.255.255", "169.254.169.254", "169.254.0.1", "0.0.0.0", "0.1.2.3",
    "100.64.0.1", "100.127.255.255", "192.0.0.1", "198.18.0.1", "224.0.0.1", "255.255.255.255",
  ]) {
    assert.equal(isPrivateIp(ip), true, `${ip} must be private`);
  }
});

t("public IPv4 addresses, including the edges of private ranges, pass", () => {
  for (const ip of ["8.8.8.8", "1.1.1.1", "93.184.216.34", "172.15.255.255", "172.32.0.1", "100.63.255.255", "100.128.0.1", "169.253.1.1", "11.0.0.1", "192.167.1.1"]) {
    assert.equal(isPrivateIp(ip), false, `${ip} must be public`);
  }
});

t("private and reserved IPv6 ranges are detected", () => {
  for (const ip of [
    "::1", "::", "fc00::1", "fd12:3456:789a::1", "fe80::1", "febf::1", "fe80::1%en0", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::ffff:7f00:1", "::ffff:a9fe:a9fe",
    "64:ff9b::7f00:1", "2001:db8::1", "0:0:0:0:0:0:0:1", "2002:7f00:1::1",
  ]) {
    assert.equal(isPrivateIp(ip), true, `${ip} must be private`);
  }
});

t("public IPv6 addresses pass, mapped public IPv4 passes", () => {
  for (const ip of ["2606:4700:4700::1111", "2a00:1450:4007:80f::200e", "::ffff:8.8.8.8"]) {
    assert.equal(isPrivateIp(ip), false, `${ip} must be public`);
  }
});

t("an address we cannot parse is treated as private (never connect to what we cannot read)", () => {
  for (const ip of ["", "not-an-ip", "1.2.3", "1.2.3.4.5", "256.1.1.1", "1::2::3", "12345::1", "gggg::1"]) {
    assert.equal(isPrivateIp(ip), true, `${JSON.stringify(ip)} must be refused`);
  }
});

t("a DNS answer set is public only if EVERY address is public, and not empty", () => {
  assert.equal(addressesArePublic(["93.184.216.34", "2606:4700:4700::1111"]), true);
  assert.equal(addressesArePublic(["93.184.216.34", "10.0.0.5"]), false); // one private is enough
  assert.equal(addressesArePublic(["8.8.8.8", "::1"]), false);
  assert.equal(addressesArePublic([]), false);
});

/* ------------------------------------------------------------ robots.txt ---- */

const rule = (txt, name) => parseRobots(txt, NAMES)[name];

t("a bot named in its own group: Disallow: / refuses it, others in the file do not", () => {
  const txt = "User-agent: GPTBot\nDisallow: /\n\nUser-agent: ClaudeBot\nDisallow: /private/\n";
  assert.deepEqual(rule(txt, "GPTBot"), { rule: "disallowed", via: "bot" });
  // Disallow: /private/ is not Disallow: / — the Python is literal on purpose.
  assert.deepEqual(rule(txt, "ClaudeBot"), { rule: "allowed", via: "bot" });
  assert.deepEqual(rule(txt, "Bingbot"), { rule: "unnamed", via: null });
});

t("Disallow: / versus an empty Disallow", () => {
  assert.equal(rule("User-agent: GPTBot\nDisallow:\n", "GPTBot").rule, "allowed");
  assert.equal(rule("User-agent: GPTBot\nDisallow: /\n", "GPTBot").rule, "disallowed");
  assert.equal(rule("User-agent: GPTBot\nAllow: /\n", "GPTBot").rule, "allowed");
});

t("the `*` group is the fallback — it only ever says 'forbidden'", () => {
  assert.deepEqual(rule("User-agent: *\nDisallow: /\n", "GPTBot"), { rule: "disallowed", via: "star" });
  // `*` forbidding nothing does not NAME the bot: unnamed, not allowed.
  assert.deepEqual(rule("User-agent: *\nDisallow:\n", "GPTBot"), { rule: "unnamed", via: null });
  assert.deepEqual(rule("User-agent: *\nDisallow: /admin\n", "GPTBot"), { rule: "unnamed", via: null });
});

t("a specific group wins over `*`, in both directions", () => {
  const closedStarOpenBot = "User-agent: *\nDisallow: /\n\nUser-agent: GPTBot\nAllow: /\n";
  assert.deepEqual(rule(closedStarOpenBot, "GPTBot"), { rule: "allowed", via: "bot" });
  assert.deepEqual(rule(closedStarOpenBot, "ClaudeBot"), { rule: "disallowed", via: "star" });
  const openStarClosedBot = "User-agent: *\nAllow: /\n\nUser-agent: GPTBot\nDisallow: /\n";
  assert.deepEqual(rule(openStarClosedBot, "GPTBot"), { rule: "disallowed", via: "bot" });
});

t("consecutive User-agent lines form ONE group", () => {
  const txt = "User-agent: GPTBot\nUser-agent: ClaudeBot\nDisallow: /\n";
  assert.equal(rule(txt, "GPTBot").rule, "disallowed");
  assert.equal(rule(txt, "ClaudeBot").rule, "disallowed");
});

t("a User-agent line after a rule opens a NEW group (the subtlety the Python warns about)", () => {
  const txt = "User-agent: GPTBot\nDisallow: /\nUser-agent: ClaudeBot\nAllow: /\n";
  assert.equal(rule(txt, "GPTBot").rule, "disallowed");
  assert.equal(rule(txt, "ClaudeBot").rule, "allowed");
});

t("a group with no rule does not exist: a trailing User-agent never reads as 'allowed'", () => {
  const txt = "User-agent: *\nDisallow: /\n\nUser-agent: GPTBot\n";
  // GPTBot has no group of its own (it never carries a rule) → falls back to `*`: forbidden.
  assert.deepEqual(rule(txt, "GPTBot"), { rule: "disallowed", via: "star" });
});

t("two blocks naming the same agents are one group, rules merged (the Python's groups[tuple(agents)])", () => {
  const apart = "User-agent: GPTBot\nAllow: /a\nUser-agent: ClaudeBot\nDisallow: /\nUser-agent: GPTBot\nDisallow: /\n";
  assert.equal(rule(apart, "GPTBot").rule, "disallowed");
  assert.equal(rule(apart, "ClaudeBot").rule, "disallowed");
  const merged = "User-agent: GPTBot\nAllow: /a\nSitemap: https://x.com/s.xml\nUser-agent: GPTBot\nDisallow: /\n";
  assert.equal(rule(merged, "GPTBot").rule, "disallowed");
});

t("case, comments, CRLF and spacing do not matter", () => {
  const txt = "# robots\r\nUSER-AGENT:  gptbot  # the one\r\nDISALLOW : /\r\n";
  assert.equal(rule(txt, "GPTBot").rule, "disallowed");
  assert.equal(rule("User-agent: *\r\nDisallow: / # all\r\n", "Bingbot").rule, "disallowed");
});

t("empty or rule-less files say nothing", () => {
  for (const txt of ["", "\n\n", "# only a comment", "Sitemap: https://x.com/s.xml", "Disallow: /\n"]) {
    assert.deepEqual(rule(txt, "GPTBot"), { rule: "unnamed", via: null });
  }
});

/* ------------------------------------------------------------- verdicts ---- */

const verdict = (over) => classifyBot({ measurable: true, status: 200, robots: "unnamed", ...over });

t("bot refused while the reference browser is served → blocked at the entrance", () => {
  for (const status of [401, 402, 403, 405, 406, 429, 503]) {
    assert.equal(verdict({ status }), "blocked_edge", `HTTP ${status}`);
  }
});

t("bot 200 → 'nothing blocking observed' — never 'allowed'", () => {
  assert.equal(verdict({ status: 200 }), "nothing_observed");
  assert.equal(verdict({ status: 200, robots: "allowed" }), "nothing_observed");
  assert.equal(verdict({ status: 200, robots: null }), "nothing_observed");
});

t("the edge refusal outranks robots.txt; robots.txt Disallow: / outranks a 200", () => {
  assert.equal(verdict({ status: 403, robots: "disallowed" }), "blocked_edge");
  assert.equal(verdict({ status: 200, robots: "disallowed" }), "blocked_robots");
});

t("a Cloudflare challenge counts as a refusal even if the status looks fine", () => {
  assert.equal(verdict({ status: 200, challenge: true }), "blocked_edge");
});

t("reference browser refused too → 'not measurable', no per-bot accusation (measured 2026-08-17)", () => {
  const ref = { measurable: false };
  for (const status of [403, 429, 503]) assert.equal(verdict({ ...ref, status }), "not_measurable");
  assert.equal(verdict({ ...ref, status: 200 }), "not_measurable");
  assert.equal(verdict({ ...ref, status: 200, robots: "unnamed" }), "not_measurable");
  // robots.txt is a fact about the file, not about the edge: it still stands.
  assert.equal(verdict({ ...ref, status: 200, robots: "disallowed" }), "blocked_robots");
  // 8 bots all in 403 must never add up to a block when the reference is also 403.
  for (const name of NAMES) {
    assert.notEqual(classifyBot({ measurable: isMeasurable(403), status: 403, robots: null }), "blocked_edge", name);
  }
});

t("no answer → no verdict", () => {
  assert.equal(verdict({ status: null }), "no_verdict");
  assert.equal(verdict({ status: null, measurable: false }), "no_verdict");
});

t("only a 200 reference is measurable (and not a challenged one)", () => {
  assert.equal(isMeasurable(200), true);
  assert.equal(isMeasurable(200, { "cf-mitigated": "challenge" }), false);
  for (const s of [null, 301, 403, 404, 429, 500, 503]) assert.equal(isMeasurable(s), false, String(s));
});

/* ------------------------------------------------------------- headers ---- */

t("Cloudflare is detected whatever the header case (the Python's real bug)", () => {
  assert.equal(detectCloudflare({ "CF-RAY": "8a1b2c3d4e5f-CDG" }), true);
  assert.equal(detectCloudflare({ "cf-ray": "abc" }), true);
  assert.equal(detectCloudflare({ Server: "cloudflare" }), true);
  assert.equal(detectCloudflare({ SERVER: "Cloudflare" }), true);
  assert.equal(detectCloudflare({ Server: "Vercel" }), false);
  assert.equal(detectCloudflare({}), false);
});

t("edge label: Cloudflare, else the server header — bounded and stripped of markup", () => {
  assert.equal(edgeLabel({ "CF-RAY": "x", Server: "nginx" }), "Cloudflare");
  assert.equal(edgeLabel({ Server: "Vercel" }), "Vercel");
  assert.equal(edgeLabel({}), null);
  const hostile = edgeLabel({ server: "<script>alert(1)</script>" + "x".repeat(200) });
  assert.ok(hostile.length <= 40 && !/[<>()]/.test(hostile), hostile);
});

t("challenge header is read case-insensitively", () => {
  assert.equal(isChallenge({ "CF-Mitigated": "challenge" }), true);
  assert.equal(isChallenge({ "cf-mitigated": "block" }), false);
  assert.equal(isChallenge({}), false);
});

/* ---------------------------------------------------------- rate limiting ---- */

t("rate limiter: 5 per window, then refused with a Retry-After; the window then resets", () => {
  const limit = createRateLimiter(5, 10 * 60_000);
  const t0 = 1_000_000;
  for (let i = 0; i < 5; i++) assert.equal(limit("1.2.3.4", t0 + i).ok, true);
  const sixth = limit("1.2.3.4", t0 + 10);
  assert.equal(sixth.ok, false);
  assert.ok(sixth.retryAfter > 0 && sixth.retryAfter <= 600, String(sixth.retryAfter));
  assert.equal(limit("5.6.7.8", t0 + 10).ok, true); // another IP is unaffected
  assert.equal(limit("1.2.3.4", t0 + 10 * 60_000 + 1).ok, true); // window over
});

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
