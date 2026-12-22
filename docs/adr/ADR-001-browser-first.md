# ADR-001: Run the checks in the browser, with an optional Worker

- Status: Accepted (2026-12-22)
- Date: 2026-12-21
- Owner: Ryan (ry-ops)

## Context

Signet checks a domain's SPF, DKIM and DMARC records, and a few related
records (MX, MTA-STS, TLS-RPT, BIMI). I want it hosted on GitHub Pages with no
server of my own, and Cloudflare only for what a static page can't do.

Every check that matters most is a DNS TXT lookup. Public resolvers offer DNS
over HTTPS with a JSON answer format:

- Cloudflare: `https://cloudflare-dns.com/dns-query?name=…&type=TXT` with
  `Accept: application/dns-json`
  ([docs](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-json/)).
- Google: `https://dns.google/resolve?name=…&type=TXT`.

Three things a page on github.io can't do:

1. Read `https://mta-sts.<domain>/.well-known/mta-sts.txt`. It is on another
   site, which almost never sends CORS headers, so the browser blocks the read.
2. Download a BIMI logo for the same reason.
3. Talk SMTP to the mail servers to test STARTTLS. Browsers can't open raw TCP,
   and Cloudflare's docs say Workers "cannot create outbound TCP connections on
   port 25" ([TCP sockets](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/)).

## Decision

1. **All SPF, DKIM and DMARC work runs in the browser.** The page queries
   Cloudflare's DoH JSON API first and Google's second. Parsing, SPF include
   expansion and lookup counting, DKIM key-size reading and grading are plain
   JavaScript modules with unit tests (`site/js`, `test/`).
2. **A small Cloudflare Worker (`worker/`) does items 1 and 2**, plus a
   `/dns` fallback for browsers that block both public resolvers. It:
   - stores nothing and has no bindings (no KV, D1, R2 or logs);
   - only fetches URLs it builds itself from a validated domain name, so it
     can't be used as an open proxy;
   - refuses MTA-STS redirects (RFC 8461) and caps file sizes (64 KB policy,
     32 KB logo);
   - limits browser callers with `ALLOWED_ORIGINS`.
   Everything else works without it; those two checks then say they need it.
   Signet's copy has run at `signet-api.ry-ops.dev` since 2026-12-22, allowing
   only `https://ry-ops.github.io`; a Deploy to Cloudflare button lets anyone
   run their own.
3. **No SMTP/STARTTLS check.** Not possible on Pages or Workers. If I want it
   later it needs a small VM or container somewhere, which is a separate
   decision.

## Consequences

- Domains people check go from their browser to Cloudflare or Google DNS.
  When a domain publishes MTA-STS or BIMI, the page also sends that domain
  name to the Worker so it can fetch the file; the Worker stores nothing and
  its logs are off. The page and README say so.
- DKIM can't be discovered exhaustively, because DNS has no way to list
  selectors. Signet tries about 40 common provider selectors plus the ones a
  person types, and says plainly when "not found" may only mean "not guessed".
- The organisational-domain lookup for DMARC uses a short heuristic, not the
  full Public Suffix List. It handles `example.com` and `example.co.uk` style
  names; unusual suffixes may be wrong.
- Tested since: the live site on github.io queries Cloudflare's DoH JSON API
  cross-origin from real browsers (Chrome, desktop and phone widths), Google's
  endpoint is configured as the fallback but hasn't been exercised from a browser. The Worker was deployed on 2026-12-22;
  its MTA-STS and BIMI endpoints were checked against real domains, and its
  CORS answer only names the github.io origin.
