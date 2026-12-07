#!/usr/bin/env node
/**
 * ai-crawler-check — can the AI crawlers reach your site?
 *
 *   node cli.ts example.com
 *   node cli.ts example.com --json
 *
 * Exit codes: 0 nothing blocking observed · 1 at least one bot blocked · 2 no verdict
 * possible (site unreachable, or the reference browser is refused too) · 64 bad input.
 */
import { checkSite, type SiteReport } from "./src/check.ts";
import { normalizeDomain, type Verdict } from "./src/robots-ia.ts";

const LABEL: Record<Verdict, string> = {
  blocked_edge: "BLOCKED at the edge (refused while a browser is served)",
  blocked_robots: "BLOCKED by robots.txt (Disallow: /)",
  nothing_observed: "nothing blocking observed",
  not_measurable: "not measurable (the reference browser is refused too)",
  no_verdict: "no answer",
};

const ERROR: Record<string, string> = {
  refused: "refused: not a public hostname, or it resolves to a private address",
  unresolved: "the name does not resolve",
  timeout: "timed out",
  network: "network error",
  redirects: "too many redirects",
  budget: "the 20 s budget ran out",
};

function usage(): never {
  console.error("usage: node cli.ts <domain> [--json]");
  process.exit(64);
}

const args = process.argv.slice(2);
const json = args.includes("--json");
const input = args.find((a) => !a.startsWith("--"));
if (!input) usage();

const domain = normalizeDomain(input);
if (!domain.ok) {
  console.error(`invalid domain (${domain.reason}): ${input}`);
  process.exit(64);
}

const report: SiteReport = await checkSite(domain.host);

function exitCode(r: SiteReport): number {
  if (!r.reachable || !r.measurable) return 2;
  return r.bots.some((b) => b.verdict === "blocked_edge" || b.verdict === "blocked_robots") ? 1 : 0;
}

if (json) {
  console.log(JSON.stringify(report, null, 2));
  process.exit(exitCode(report));
}

if (!report.reachable) {
  console.log(`${domain.host}: ${ERROR[report.error] ?? report.error}`);
  process.exit(2);
}

const r = report;
console.log(`${r.host}${r.finalHost !== r.host ? ` → ${r.finalHost}` : ""}`);
console.log(`  reference browser : HTTP ${r.referenceStatus}${r.measurable ? "" : "  (refused: no per-bot verdict is possible)"}`);
console.log(`  edge              : ${r.edge ?? "unknown"}${r.cloudflare ? "  (Cloudflare can block AI crawlers by default)" : ""}`);
console.log(`  robots.txt        : ${r.robotsFile}`);
console.log("");
const width = Math.max(...r.bots.map((b) => b.name.length));
for (const b of r.bots) {
  const robots = b.robots ? `robots.txt: ${b.robots.rule}` : "robots.txt: —";
  const status = b.status === null ? "—" : String(b.status);
  console.log(`  ${b.name.padEnd(width)}  HTTP ${status.padEnd(3)}  ${robots.padEnd(24)}  ${LABEL[b.verdict]}`);
}
console.log("");
console.log('A 200 does not prove a bot is allowed: real crawlers are verified by IP, this tool only borrows their name.');
process.exit(exitCode(r));
