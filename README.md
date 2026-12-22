# Signet

**Check a domain's SPF, DKIM and DMARC records, in your browser.**

Live site: https://ry-ops.github.io/signet/

Paste a domain and Signet tells you, in plain words, whether others can send
mail as that domain and what to change.

## What it checks

- **SPF**: finds the record, expands every `include` and `redirect`, counts DNS
  lookups against the 10-lookup limit and "void" lookups against the limit of 2,
  flags `+all`, `?all`, `ptr`, multiple records, loops and broken includes.
- **DKIM**: checks the selectors you enter plus about 40 common provider
  selectors, reads the RSA key size from the public key, flags revoked keys,
  test mode and keys under 2048 bits.
- **DMARC**: reads every tag, explains the policy, checks subdomain policy and
  `pct`, and checks that outside report addresses have published permission
  (`<domain>._report._dmarc.<their-domain>`).
- **Extras**: MX (including null MX), MTA-STS, TLS-RPT, BIMI and the DNSSEC flag.
  Each missing one gets a "How to add it" block with the records to publish
  (the MTA-STS policy file is filled in with your MX hosts). TLS-RPT and MTA-STS
  are worth 5 points each; MX and BIMI don't change the score.
- An overall A–F grade with a fix for each problem.

Links are shareable: `?domain=example.com&selectors=selector1`.

## How it works

Everything runs in the browser against Cloudflare's public DNS-over-HTTPS JSON
API, with Google's as a fallback. Nothing is stored and there is no backend.

An optional Cloudflare Worker (`worker/`) adds the two checks a browser can't
do on its own: reading the MTA-STS policy file and the BIMI logo, which live on
other sites without CORS. See [worker/README.md](worker/README.md) and
[ADR-001](docs/adr/ADR-001-browser-first.md).

There is no SMTP/STARTTLS test: browsers can't open raw connections and
Cloudflare Workers can't use port 25.

## Run it locally

```sh
npm test          # unit and page tests, no dependencies
npm run serve     # http://localhost:8080 (unbuilt, styles linked)
node scripts/build.mjs _site   # what GitHub Pages serves: styles inlined
```

The page follows the ry-ops project site playbook (the proxmox-mcp-server site is the
current benchmark): ry-ops.dev palette and fonts, light and dark mode, three animated
drawings with still frames and a Pause motion control, JSON-LD, llms.txt and a social card.
`scripts/page.py` (with the drawings in `scripts/art.py`) writes `site/index.html` and
`site/404.html`: edit those and run `python3 scripts/page.py site`. The page prints the number of
tests per function (from `scripts/testcounts.mjs`, which you can also run on its own), so run
`page.py` again after adding tests; `npm test` fails if the page is out of date or if an exported
function has no test. `scripts/og.svg` is the source of `site/og.png` (`rsvg-convert -w 1200 -h 630 scripts/og.svg -o site/og.png`).

## Layout

```
site/            the static site (scripts/build.mjs turns it into what Pages serves)
  js/dns.js      DNS-over-HTTPS client with fallback
  js/spf.js      SPF parsing, include expansion, lookup counting
  js/dkim.js     DKIM selectors and key-size reading
  js/dmarc.js    DMARC parsing and report-permission checks
  js/extras.js   MX, MTA-STS, TLS-RPT, BIMI and the overall grade
  js/config.js   name, repo and optional Worker URL
worker/          optional Cloudflare Worker
test/            node --test unit tests
docs/adr/        decisions
```

## Support

If Signet saves you time: [GitHub Sponsors](https://github.com/sponsors/ry-ops)
or [Ko-fi](https://ko-fi.com/ryops).

Made by Ryan under the ry-ops name. More at [ry-ops.dev](https://ry-ops.dev).

MIT licensed.
