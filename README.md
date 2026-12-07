# ai-crawler-check

**English** · [Français](README.fr.md)

Can the AI crawlers reach your site? This tool asks your homepage with the user-agent of 8 crawlers (GPTBot, OAI-SearchBot, PerplexityBot, Google-Extended, ClaudeBot, Claude-SearchBot, Bingbot, Applebot-Extended), compares each answer with a normal browser request, and reads what your `robots.txt` says about each of them.

No dependencies. Node 22.18 or later runs the TypeScript source directly.

Online version, no install: **https://www.zaouri.com/outils/robots-ia**

```
$ node cli.ts www.zaouri.com
www.zaouri.com
  reference browser : HTTP 200
  edge              : Vercel
  robots.txt        : found

  GPTBot             HTTP 200  robots.txt: allowed       nothing blocking observed
  ClaudeBot          HTTP 200  robots.txt: allowed       nothing blocking observed
  ...
```

## Why

A `robots.txt` that allows a bot says nothing about what your CDN does. Since 1 July 2025, Cloudflare blocks AI crawlers by default on new domains ([Cloudflare](https://blog.cloudflare.com/content-independence-day-no-ai-crawl-without-compensation/)). A site can be open in its `robots.txt` and closed at the edge, and its owner has no reason to know.

## Use

```bash
git clone https://github.com/Suprjack/ai-crawler-check.git
cd ai-crawler-check
node cli.ts example.com          # readable report
node cli.ts example.com --json   # machine-readable
npm test                         # 36 offline tests
```

Exit codes: `0` nothing blocking observed · `1` at least one bot blocked · `2` no verdict possible · `64` invalid input.

## What a result proves, and what it does not

| Verdict | Meaning |
|---|---|
| **blocked at the edge** | The bot's user-agent gets 401/402/403/405/406/429/503 or a Cloudflare challenge, while the browser request gets 200 on the same URL. A block is demonstrated. |
| **blocked by robots.txt** | The group that names this bot says `Disallow: /`. |
| **nothing blocking observed** | The bot's user-agent was answered. This is **not** "allowed": real crawlers are verified by their IP addresses, this tool only borrows their name. |
| **not measurable** | The reference browser request is refused too. Without that difference there is nothing to compare, so no bot is reported as blocked. |
| **no answer** | Network failure on that request. |

The "not measurable" rule exists because of a real case: a site behind Cloudflare answered 403 to the browser request **and** to the 8 bots. An earlier version reported "8 bots blocked, 0/8". That was false: the browser request was refused for the same reason, so nothing showed that the bots were treated differently.

## Safety, when you put it behind a web form

The check calls hosts chosen by whoever types the domain. `src/check.ts` therefore:

- accepts only a DNS hostname (no IP literal, no port, no `localhost`, `.local`, `.internal`…), and checks it again at every redirect;
- resolves A and AAAA itself and refuses if **any** answer is a private or reserved address;
- pins the connection to the address it just checked, so a second DNS answer cannot swap in a private one (DNS rebinding);
- follows at most 3 redirects, 6 s per request, 20 s per check, reads at most 64 KB, and never returns the remote body.

`createRateLimiter` in `src/robots-ia.ts` is in-memory only: it slows one client on one instance, it is not a global limit.

## Files

| File | Role |
|---|---|
| `src/robots-ia.ts` | Pure logic: domain input, private addresses, `robots.txt` reading, verdicts. |
| `src/check.ts` | Network side: guarded requests, the full check. |
| `cli.ts` | Command line. |
| `test/robots-ia.test.mjs` | Offline tests, written as attacks. |

## Licence

MIT. Made by [ZAOURI](https://www.zaouri.com), a web, SEO and GEO agency in Marrakech. The same check is part of our GEO audit.
