import { Resolver } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import type { LookupFunction } from "node:net";
import {
  BOTS,
  BROWSER_UA,
  addressesArePublic,
  classifyBot,
  detectCloudflare,
  edgeLabel,
  isChallenge,
  isMeasurable,
  lowerHeaders,
  normalizeDomain,
  parseRobots,
  type RobotsReading,
  type Verdict,
} from "./robots-ia.ts";

/**
 * Network side of the check. Node only (node:dns, node:https).
 *
 * This is a proxy: a stranger picks the hosts we call. The guarantees, all enforced
 * here and not in the route:
 *  - only a DNS hostname is ever requested (re-checked on every redirect hop, so a
 *    `Location: http://127.0.0.1/` or `http://169.254.169.254/` dies at the first check);
 *  - the name is resolved HERE (A + AAAA); if ANY answer is private/reserved, no connection;
 *  - the connection is then pinned to the address that was just validated (custom
 *    `lookup`), so a second DNS answer cannot swap in a private one between the check
 *    and the connect (DNS rebinding). `fetch()` cannot pin; `node:https` can;
 *  - redirects are followed by hand, at most 3, default ports only;
 *  - 6 s per request, 20 s for the whole check, at most 64 KB of any body, and the
 *    remote body is never returned to the caller — only status codes and a few derived words.
 */

const TIMEOUT_MS = 6_000;
const BUDGET_MS = 20_000;
const MAX_REDIRECTS = 3;
const MAX_BODY = 64 * 1024;
const CONCURRENCY = 4;
const DNS_TIMEOUT_MS = 3_000;

export type FetchError = "refused" | "unresolved" | "timeout" | "network" | "redirects" | "budget";

type Fetched =
  | { status: number; headers: Record<string, string>; body: string; origin: string; error?: undefined }
  | { status: null; error: FetchError };

/* -------------------------------------------------------------------- DNS ---- */

type Pinned = { address: string; family: 4 | 6 };

/** Resolve A + AAAA and demand that every answer is public. IPv4 preferred for the connection. */
async function resolvePublic(host: string): Promise<Pinned | FetchError> {
  const resolver = new Resolver({ timeout: DNS_TIMEOUT_MS, tries: 1 });
  const [v4, v6] = await Promise.allSettled([resolver.resolve4(host), resolver.resolve6(host)]);
  const a4 = v4.status === "fulfilled" ? v4.value : [];
  const a6 = v6.status === "fulfilled" ? v6.value : [];
  if (a4.length + a6.length === 0) return "unresolved";
  if (!addressesArePublic([...a4, ...a6])) return "refused";
  return a4.length > 0 ? { address: a4[0], family: 4 } : { address: a6[0], family: 6 };
}

/* ---------------------------------------------------------------- one hop ---- */

function rawRequest(
  url: URL,
  pinned: Pinned,
  ua: string,
  accept: string,
  maxBytes: number,
  timeoutMs: number
): Promise<{ status: number; headers: Record<string, string>; body: string } | FetchError> {
  return new Promise((resolve) => {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), timeoutMs);
    let settled = false;
    const done = (v: { status: number; headers: Record<string, string>; body: string } | FetchError) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(v);
    };

    // The only DNS answer this socket will ever see is the one we validated.
    const lookup: LookupFunction = (_hostname, options, cb) => {
      if (options.all) cb(null, [{ address: pinned.address, family: pinned.family }]);
      else cb(null, pinned.address, pinned.family);
    };

    const mod = url.protocol === "https:" ? https : http;
    const req = mod.request(
      {
        hostname: url.hostname,
        path: `${url.pathname}${url.search}`,
        method: "GET",
        headers: { "user-agent": ua, accept },
        // SNI and certificate check stay on the hostname, not on the pinned address.
        servername: url.hostname,
        lookup,
        agent: false, // no keep-alive pool shared between differently-pinned requests
        signal: ctl.signal,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const headers = lowerHeaders(res.headers);
        if (maxBytes === 0) {
          done({ status, headers, body: "" });
          res.destroy();
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (c: Buffer) => {
          chunks.push(c);
          size += c.length;
          if (size >= maxBytes) {
            done({ status, headers, body: Buffer.concat(chunks).subarray(0, maxBytes).toString("utf8") });
            res.destroy();
          }
        });
        res.on("end", () => done({ status, headers, body: Buffer.concat(chunks).toString("utf8") }));
        // Cut short after the headers: keep what we have, the status is real.
        res.on("error", () => done({ status, headers, body: Buffer.concat(chunks).toString("utf8") }));
      }
    );
    req.on("error", () => done(ctl.signal.aborted ? "timeout" : "network"));
    req.end();
  });
}

const REDIRECTS = new Set([301, 302, 303, 307, 308]);

/**
 * GET with every guard above. Never throws: any failure is a `FetchError` value.
 * `deadline` is the absolute end of the whole check (ms epoch).
 */
async function guardedGet(
  start: string,
  ua: string,
  deadline: number,
  opts: { accept: string; maxBytes: number }
): Promise<Fetched> {
  let url: URL;
  try {
    url = new URL(start);
  } catch {
    return { status: null, error: "refused" };
  }

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const left = deadline - Date.now();
    if (left < 300) return { status: null, error: "budget" };

    // Same validation as the visitor's input, applied to every hop: scheme, no
    // credentials, no explicit port, and a real DNS hostname (no IP literal).
    const named = normalizeDomain(url.hostname);
    if (
      !named.ok ||
      (url.protocol !== "https:" && url.protocol !== "http:") ||
      url.username ||
      url.password ||
      url.port
    ) {
      return { status: null, error: "refused" };
    }

    const pinned = await resolvePublic(named.host);
    if (typeof pinned === "string") return { status: null, error: pinned };

    const res = await rawRequest(url, pinned, ua, opts.accept, opts.maxBytes, Math.min(TIMEOUT_MS, deadline - Date.now()));
    if (typeof res === "string") return { status: null, error: res };

    const location = res.headers["location"];
    if (REDIRECTS.has(res.status) && location) {
      if (hop === MAX_REDIRECTS) return { status: null, error: "redirects" };
      try {
        url = new URL(location, url);
      } catch {
        return { status: null, error: "refused" };
      }
      continue;
    }
    return { status: res.status, headers: res.headers, body: res.body, origin: url.origin };
  }
  return { status: null, error: "redirects" };
}

/** Run `fn` over `items`, at most `limit` at a time, results in order. */
async function mapLimit<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

/* ------------------------------------------------------------ the report ---- */

export type BotResult = {
  name: string;
  robots: RobotsReading | null;
  status: number | null;
  verdict: Verdict;
};

export type SiteReport =
  | { reachable: false; error: FetchError }
  | {
      reachable: true;
      host: string;
      /** Host actually reached after redirects (e.g. exemple.com → www.exemple.com). */
      finalHost: string;
      referenceStatus: number;
      measurable: boolean;
      cloudflare: boolean;
      edge: string | null;
      /** found · absent (404/410: nothing is forbidden) · unreadable */
      robotsFile: "found" | "absent" | "unreadable";
      bots: BotResult[];
    };

/**
 * The whole check: reference browser first (its verdict conditions everything else),
 * then robots.txt and the 8 bots, 4 at a time. The remote body never leaves this
 * function — robots.txt is parsed here and only the per-bot reading is returned.
 */
export async function checkSite(host: string): Promise<SiteReport> {
  const deadline = Date.now() + BUDGET_MS;

  const ref = await guardedGet(`https://${host}/`, BROWSER_UA, deadline, { accept: "text/html", maxBytes: 0 });
  if (ref.status === null) return { reachable: false, error: ref.error };

  const origin = ref.origin;
  const measurable = isMeasurable(ref.status, ref.headers);

  type Job = { kind: "robots" } | { kind: "bot"; name: string; ua: string };
  const jobs: Job[] = [{ kind: "robots" }, ...BOTS.map(([name, ua]) => ({ kind: "bot" as const, name, ua }))];
  const results = await mapLimit(jobs, CONCURRENCY, (job) =>
    job.kind === "robots"
      ? guardedGet(`${origin}/robots.txt`, BROWSER_UA, deadline, { accept: "text/plain,*/*", maxBytes: MAX_BODY })
      : guardedGet(`${origin}/`, job.ua, deadline, { accept: "text/html", maxBytes: 0 })
  );

  const robotsRes = results[0];
  let robotsFile: "found" | "absent" | "unreadable" = "unreadable";
  let readings: Record<string, RobotsReading> | null = null;
  if (robotsRes.status === 200) {
    robotsFile = "found";
    readings = parseRobots(robotsRes.body, BOTS.map(([n]) => n));
  } else if (robotsRes.status === 404 || robotsRes.status === 410) {
    robotsFile = "absent";
  }

  const bots: BotResult[] = BOTS.map(([name], i) => {
    const r = results[i + 1];
    const reading = readings?.[name] ?? null;
    const status = r.status;
    return {
      name,
      robots: reading,
      status,
      verdict: classifyBot({
        measurable,
        status,
        challenge: r.status === null ? false : isChallenge(r.headers),
        robots: reading?.rule ?? null,
      }),
    };
  });

  return {
    reachable: true,
    host,
    finalHost: new URL(origin).hostname,
    referenceStatus: ref.status,
    measurable,
    cloudflare: detectCloudflare(ref.headers),
    edge: edgeLabel(ref.headers),
    robotsFile,
    bots,
  };
}
