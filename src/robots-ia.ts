import { domainToASCII } from "node:url";

/**
 * Pure logic of the AI-crawler check — no network, no framework, testable with
 * `node test/robots-ia.test.mjs`.
 *
 * Same 8 bots, same user-agents and same verdict rule as the in-house Python control
 * it was ported from. Every refusal below exists because of a measured failure.
 *
 * WHAT A RESULT PROVES, AND WHAT IT DOES NOT
 *  - A 403 / 429 / 503 / challenge answered to a bot's user-agent while a normal
 *    browser gets 200 on the same URL: a block is demonstrated.
 *  - A 200 proves NOTHING the other way. Real crawlers are verified by signed IP; we
 *    only borrow a name. "Nothing blocking observed", never "allowed".
 *  - If the reference "browser" request is itself refused, there is no asymmetry and
 *    therefore no verdict at all (measured 2026-08-17 on a site behind Cloudflare:
 *    reference 403, 8 bots 403 — a 0/8 that would have accused the owner of a block
 *    nobody had shown).
 *
 * Keep this file free of framework imports and path aliases: the test loads it
 * straight from disk.
 */

/* ------------------------------------------------------------------ bots ---- */

/** The 8 bots checked — same list, same order, same user-agents as the original Python control. */
export const BOTS = [
  ["GPTBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; GPTBot/1.2; +https://openai.com/gptbot"],
  ["OAI-SearchBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-SearchBot/1.0; +https://openai.com/searchbot"],
  ["PerplexityBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot"],
  ["Google-Extended", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"],
  ["ClaudeBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ClaudeBot/1.0; +claudebot@anthropic.com"],
  ["Claude-SearchBot", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; Claude-SearchBot/1.0; +claudebot@anthropic.com"],
  ["Bingbot", "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"],
  ["Applebot-Extended", "Mozilla/5.0 (compatible; Applebot-Extended/1.0; +http://www.apple.com/go/applebot)"],
] as const;

export type BotName = (typeof BOTS)[number][0];

export const BROWSER_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0 Safari/537.36";

/* ------------------------------------------------------ domain normalising ---- */

export type DomainRefusal =
  | "empty" // nothing typed
  | "too_long" // > 253 characters, or a label > 63
  | "ip" // a literal IP address, in any notation
  | "port" // host:port
  | "local" // localhost, .local, .internal… — never a public site
  | "invalid"; // anything else that is not a hostname

export type DomainCheck = { ok: true; host: string } | { ok: false; reason: DomainRefusal };

/** Names that can only ever resolve inside someone's network. */
const RESERVED_TLDS = new Set([
  "localhost", "local", "localdomain", "internal", "intranet", "lan", "home", "corp",
  "private", "test", "invalid", "example", "onion", "arpa",
]);

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** A TLD is letters (or an IDN `xn--` form): this is what rules out `127.1`, `0x7f.1`, `169.254.169.254`. */
const TLD = /^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;

/**
 * "https://www.Exemple.com/page?x=1" → "www.exemple.com". The `www.` is kept exactly as
 * typed: the visitor may mean either, and we test what they typed.
 *
 * Accepts only a DNS hostname. Everything else is refused here, before any network
 * call: IP literals (v4, v6, decimal/hex/octal forms), ports, userinfo, `localhost`,
 * a name with no TLD, anything > 253 characters.
 */
export function normalizeDomain(input: unknown): DomainCheck {
  if (typeof input !== "string") return { ok: false, reason: "invalid" };
  // Bound the work before doing any parsing: a megabyte of input is not a domain.
  if (input.length > 2048) return { ok: false, reason: "too_long" };

  let s = input.trim().toLowerCase();
  if (!s) return { ok: false, reason: "empty" };

  const scheme = s.match(/^([a-z][a-z0-9+.-]*):\/\//);
  if (scheme) {
    if (scheme[1] !== "http" && scheme[1] !== "https") return { ok: false, reason: "invalid" };
    s = s.slice(scheme[0].length);
  }
  // Authority only: drop the path, the query and the fragment.
  s = s.split(/[/?#\\]/, 1)[0];

  if (s.includes("@")) return { ok: false, reason: "invalid" }; // userinfo: http://good.com@evil.com
  if (s.startsWith("[")) return { ok: false, reason: "ip" }; // [::1]
  if (s.includes(":")) {
    // host:port, or a bare IPv6 address. A bare IPv6 has two or more colons.
    return { ok: false, reason: s.split(":").length > 2 ? "ip" : "port" };
  }

  if (s.endsWith(".")) s = s.slice(0, -1); // absolute form "exemple.com."
  if (!s) return { ok: false, reason: "empty" };

  // Internationalised names (marché.ma) → punycode, once, with the platform's own IDNA.
  const ascii = domainToASCII(s);
  if (!ascii) return { ok: false, reason: "invalid" };
  if (ascii.length > 253) return { ok: false, reason: "too_long" };

  const labels = ascii.split(".");
  if (labels.some((l) => l.length > 63)) return { ok: false, reason: "too_long" };
  if (labels.length < 2) return { ok: false, reason: ascii === "localhost" ? "local" : "invalid" };

  const tld = labels[labels.length - 1];
  if (RESERVED_TLDS.has(tld)) return { ok: false, reason: "local" };
  if (!TLD.test(tld)) {
    // All-numeric (or hex-looking) last label = an IP in disguise, not a TLD.
    return { ok: false, reason: /^(?:0x[0-9a-f]*|\d+)$/.test(tld) ? "ip" : "invalid" };
  }
  if (!labels.every((l) => LABEL.test(l))) return { ok: false, reason: "invalid" };

  return { ok: true, host: ascii };
}

/* ------------------------------------------------------------ IP addresses ---- */

/** → 4 octets, or null when it is not a canonical dotted-quad. */
function parseIPv4(s: string): number[] | null {
  const m = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n <= 255) ? o : null;
}

/** → 8 groups of 16 bits, or null. Handles `::` and a trailing embedded IPv4. */
function parseIPv6(input: string): number[] | null {
  let s = input;
  const pct = s.indexOf("%"); // zone id: fe80::1%en0
  if (pct !== -1) s = s.slice(0, pct);
  if (!s.includes(":")) return null;

  // Embedded IPv4 tail → two hex groups.
  const lastColon = s.lastIndexOf(":");
  const tail = s.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIPv4(tail);
    if (!v4) return null;
    s = `${s.slice(0, lastColon + 1)}${((v4[0] << 8) | v4[1]).toString(16)}:${((v4[2] << 8) | v4[3]).toString(16)}`;
  }

  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string): number[] | null => {
    if (part === "") return [];
    const out: number[] = [];
    for (const g of part.split(":")) {
      if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = parse(halves[0]);
  const rest = halves.length === 2 ? parse(halves[1]) : [];
  if (!head || !rest) return null;

  if (halves.length === 1) return head.length === 8 ? head : null;
  const fill = 8 - head.length - rest.length;
  if (fill < 1) return null; // "::" must stand for at least one group
  return [...head, ...new Array<number>(fill).fill(0), ...rest];
}

function isPrivateV4([a, b, c]: number[]): boolean {
  return (
    a === 0 || // 0.0.0.0/8 "this network"
    a === 10 || // 10/8
    (a === 100 && b >= 64 && b <= 127) || // 100.64/10 carrier-grade NAT
    a === 127 || // loopback
    (a === 169 && b === 254) || // link-local, incl. the cloud metadata endpoint 169.254.169.254
    (a === 172 && b >= 16 && b <= 31) || // 172.16/12
    (a === 192 && b === 0 && c === 0) || // 192.0.0.0/24 IETF protocol assignments
    (a === 192 && b === 0 && c === 2) || // TEST-NET-1
    (a === 192 && b === 168) || // 192.168/16
    (a === 198 && (b === 18 || b === 19)) || // 198.18/15 benchmarking
    (a === 198 && b === 51 && c === 100) || // TEST-NET-2
    (a === 203 && b === 0 && c === 113) || // TEST-NET-3
    a >= 224 // multicast, reserved, broadcast
  );
}

/**
 * True when the address is not a routable public one — or when it cannot be parsed:
 * an address we cannot read is an address we do not connect to.
 */
export function isPrivateIp(ip: string): boolean {
  const v4 = parseIPv4(ip);
  if (v4) return isPrivateV4(v4);

  const g = parseIPv6(ip);
  if (!g) return true;

  const allZero = (from: number, to: number) => g.slice(from, to).every((x) => x === 0);
  if (allZero(0, 8)) return true; // :: unspecified
  if (allZero(0, 7) && g[7] === 1) return true; // ::1 loopback

  // IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::a.b.c.d)
  // carry an IPv4 destination: judge that one.
  const embedded = [g[6] >> 8, g[6] & 255, g[7] >> 8, g[7] & 255];
  if (allZero(0, 5) && (g[5] === 0xffff || g[5] === 0)) return isPrivateV4(embedded);
  if (g[0] === 0x64 && g[1] === 0xff9b && allZero(2, 6)) return isPrivateV4(embedded);

  if ((g[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xffc0) === 0xfec0) return true; // fec0::/10 deprecated site-local
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x2002) return isPrivateV4([g[1] >> 8, g[1] & 255, g[2] >> 8]); // 6to4 embeds an IPv4
  return false;
}

/** DNS answers are acceptable only if there is at least one and EVERY one is public. */
export function addressesArePublic(addresses: readonly string[]): boolean {
  return addresses.length > 0 && addresses.every((a) => !isPrivateIp(a));
}

/* ------------------------------------------------------------ robots.txt ---- */

/** True allowed · false disallowed · null not named — the Python's tri-state, named. */
export type RobotsRule = "allowed" | "disallowed" | "unnamed";

export type RobotsReading = {
  rule: RobotsRule;
  /** `bot`: a group names this bot. `star`: the `User-agent: *` fallback decided. */
  via: "bot" | "star" | null;
};

type Group = { agents: string[]; rules: [string, string][] };

/**
 * Reads what robots.txt says about each bot. Deliberately literal, like the Python:
 * the protocol's precedence is not reimplemented, we show the visitor what their file
 * says about each bot, plus the `*` fallback.
 *
 * Consecutive `User-agent` lines form ONE group; a `User-agent` line that follows a
 * rule opens a new one. A group exists only once it carries a rule — otherwise every
 * prefix of a run of User-agent lines would create an empty group, and an empty group
 * reads "nothing forbidden": a false "allowed".
 */
export function parseRobots(body: string, names: readonly string[]): Record<string, RobotsReading> {
  // Keyed by the exact run of agents, like the Python's `groups[tuple(agents)]`: two
  // blocks that name the same agents are one group, rules merged.
  const byAgents = new Map<string, Group>();
  let agents: string[] = [];
  let collecting = true;

  for (const raw of body.split(/\r\n|\r|\n/)) {
    const line = raw.split("#")[0].trim();
    if (!line) continue;
    const i = line.indexOf(":");
    const key = (i === -1 ? line : line.slice(0, i)).trim().toLowerCase();
    const value = i === -1 ? "" : line.slice(i + 1).trim();

    if (key === "user-agent") {
      if (!collecting) {
        agents = [];
        collecting = true;
      }
      agents.push(value.toLowerCase());
    } else if ((key === "allow" || key === "disallow") && agents.length > 0) {
      collecting = false;
      const id = agents.join("\n");
      let group = byAgents.get(id);
      if (!group) {
        group = { agents: [...agents], rules: [] };
        byAgents.set(id, group);
      }
      group.rules.push([key, value]);
    }
  }
  const groups = [...byAgents.values()];

  const blocksAll = (g: Group) => g.rules.some(([k, v]) => k === "disallow" && v === "/");

  const out: Record<string, RobotsReading> = {};
  for (const name of names) {
    const agent = name.toLowerCase();
    const own = groups.find((g) => g.agents.includes(agent));
    if (own) {
      out[name] = { rule: blocksAll(own) ? "disallowed" : "allowed", via: "bot" };
      continue;
    }
    const star = groups.find((g) => g.agents.includes("*"));
    // The `*` group only ever says "forbidden"; when it forbids nothing it still does not
    // NAME the bot, so the honest reading stays "unnamed" (Python: None).
    out[name] = star && blocksAll(star) ? { rule: "disallowed", via: "star" } : { rule: "unnamed", via: null };
  }
  return out;
}

/* ------------------------------------------------------------- verdicts ---- */

/** 401 / 402 / 403 / 405 / 406 / 429 / 503 — the Python's refusal list. */
const REFUSED = new Set([401, 402, 403, 405, 406, 429, 503]);

export type Verdict =
  | "blocked_edge" // refused at the entrance while the reference browser is served
  | "blocked_robots" // robots.txt says `Disallow: /`
  | "nothing_observed" // answered; never "authorised" — see the header of this file
  | "not_measurable" // the reference browser is refused too: no asymmetry, no verdict
  | "no_verdict"; // no answer at all (network)

/** Headers are compared lower-cased: Node already lower-cases, but this was a real bug in the Python. */
export function lowerHeaders(h: Record<string, string | string[] | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : v;
  }
  return out;
}

/** Cloudflare: `cf-ray` on any response, or `server: cloudflare`. Header names are case-insensitive. */
export function detectCloudflare(headers: Record<string, string | string[] | undefined>): boolean {
  const h = lowerHeaders(headers);
  return Boolean(h["cf-ray"]) || (h["server"] ?? "").toLowerCase().includes("cloudflare");
}

/** Cloudflare's interactive challenge announces itself in `cf-mitigated`. */
export function isChallenge(headers: Record<string, string | string[] | undefined>): boolean {
  return (lowerHeaders(headers)["cf-mitigated"] ?? "").toLowerCase() === "challenge";
}

/** What the visitor may be told about the edge: bounded and stripped of anything but plain tokens. */
export function edgeLabel(headers: Record<string, string | string[] | undefined>): string | null {
  const h = lowerHeaders(headers);
  if (detectCloudflare(h)) return "Cloudflare";
  const server = (h["server"] ?? "").replace(/[^A-Za-z0-9 ._/-]/g, "").trim().slice(0, 40);
  return server || null;
}

/** The reference browser request is the only thing that makes a per-bot verdict possible. */
export function isMeasurable(refStatus: number | null, refHeaders: Record<string, string | string[] | undefined> = {}): boolean {
  return refStatus === 200 && !isChallenge(refHeaders);
}

/**
 * The per-bot rule, in its order:
 *  1. no answer → no verdict;
 *  2. refused (or challenged) → blocked at the edge if the reference was served, else not measurable;
 *  3. robots.txt `Disallow: /` → blocked by robots.txt;
 *  4. reference not served → not measurable;
 *  5. otherwise → nothing blocking observed.
 */
export function classifyBot(args: {
  measurable: boolean;
  status: number | null;
  challenge?: boolean;
  robots: RobotsRule | null;
}): Verdict {
  const { measurable, status, challenge = false, robots } = args;
  if (status === null) return "no_verdict";
  if (REFUSED.has(status) || challenge) return measurable ? "blocked_edge" : "not_measurable";
  if (robots === "disallowed") return "blocked_robots";
  if (!measurable) return "not_measurable";
  return "nothing_observed";
}

/* ---------------------------------------------------------- rate limiting ---- */

export type RateLimiter = (key: string, now?: number) => { ok: true } | { ok: false; retryAfter: number };

/**
 * Fixed-window counter, in memory.
 *
 * BEST EFFORT ONLY: the Map lives in one serverless instance. It is not shared between
 * serverless instances, resets on cold start, and a distributed caller walks around it.
 * It slows one scripted client on a warm instance; it is not a ceiling. The hard bound
 * on what a single call can do is elsewhere (8+2 requests, 20 s, 64 KB, no body returned).
 */
export function createRateLimiter(max: number, windowMs: number): RateLimiter {
  const buckets = new Map<string, { count: number; resetAt: number }>();
  return (key, now = Date.now()) => {
    if (buckets.size > 5_000) for (const [k, b] of buckets) if (b.resetAt <= now) buckets.delete(k);
    const b = buckets.get(key);
    if (!b || b.resetAt <= now) {
      buckets.set(key, { count: 1, resetAt: now + windowMs });
      return { ok: true };
    }
    if (b.count >= max) return { ok: false, retryAfter: Math.max(1, Math.ceil((b.resetAt - now) / 1000)) };
    b.count += 1;
    return { ok: true };
  };
}
