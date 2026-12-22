# Signet

**Can someone send mail as you? Signet is a free SPF, DKIM and DMARC checker that runs in your browser. It also checks MX, MTA-STS, TLS-RPT and BIMI, scores your domain out of 100, and gives you the exact DNS records to paste to reach 100.**

**Live site: https://ry-ops.github.io/signet/** · **[Wiki](https://github.com/ry-ops/signet/wiki)** · MIT licensed · free, no sign-up, nothing stored

![Animation: example.com is typed and Check pressed; makeResolver sends 48 DNS queries over HTTPS, the seven checks light up, and the score ring fills to 100, grade A](docs/anim/overview.svg)

---

## Contents

- [Why Signet exists](#why-signet-exists)
- [What it does](#what-it-does)
- [How to use it](#how-to-use-it)
- [What each check looks at](#what-each-check-looks-at)
- [How the score works](#how-the-score-works)
- [How it works under the hood](#how-it-works-under-the-hood)
- [Why it's built this way](#why-its-built-this-way)
- [What it can't check](#what-it-cant-check)
- [Privacy](#privacy)
- [Tests](#tests)
- [Run it, change it, deploy it](#run-it-change-it-deploy-it)
- [Repository layout](#repository-layout)
- [FAQ](#faq)
- [Support](#support)

For longer guides — reaching 100 safely, each record in depth, troubleshooting, architecture and contributing — see the **[wiki](https://github.com/ry-ops/signet/wiki)**.

---

## Why Signet exists

Email was built without any proof of who sent a message. The From line is just text: anyone, anywhere, can write `From: billing@yourcompany.com` and press send. Three DNS records fix that, and they only work as a set:

| Record | The question a receiving mail server asks | What it is |
| --- | --- | --- |
| **SPF** | *Is this server allowed to send for this domain?* | A list of the servers and services that may send your mail. |
| **DKIM** | *Was this message really signed by the domain, and is it unchanged?* | A public key in DNS; your mail service signs every message with the matching private key. |
| **DMARC** | *Both of those failed — what does the owner want done?* | Your policy (`none`, `quarantine` or `reject`) and where to send reports. |

Getting them right is harder than it looks. SPF silently breaks after 10 DNS lookups and nobody tells you. DKIM keys hide behind selector names you can't list. DMARC's tags interact in non-obvious ways, and moving to `reject` too early can send your own invoices to spam. Since 2024 Gmail and Yahoo **require** SPF, DKIM and DMARC from bulk senders, so "mostly set up" now means "mail that doesn't arrive".

Most checkers either dump raw records at you or grade you without saying what to change. Signet was built to do three things differently:

1. **Explain in plain words** what each record does and what is wrong with yours.
2. **Hand you the fix**: the exact record to publish, built from what it found on *your* domain, in a safe order.
3. **Run in your browser**, against public DNS, with no database, accounts or logs. (Two files browsers can't fetch go through a small helper that stores nothing; see [Privacy](#privacy).)

## What it does

Type a domain (and optionally your DKIM selector) and press **Check**. Within a couple of seconds you get:

- **A grade and a score out of 100** (A–F), with Pass / Needs work / Fail badges for SPF, DKIM and DMARC.
- **"How do I get to 100?"** — every missing point as a numbered step, with how many points it's worth, how much effort it is, whether it can affect real mail, and a ready-to-paste record.
- **A card per record** with every finding explained, the record as published, and expandable details (every SPF include expanded into a tree, every DMARC tag explained).
- **Delivery extras** — MX, TLS-RPT, MTA-STS and BIMI — each with a "How to add it" guide when it's missing.

Every missing point becomes a numbered step, in an order that won't break real mail. Here is a domain with Microsoft 365 MX records and nothing else, run through `scoreReport()`:

![Animation: seven steps from scoreReport() tick off one by one, SPF +25, DKIM +25, DMARC +25, TLS-RPT +5, MTA-STS +5, then quarantine +10 and reject +5 flagged as able to stop real mail, while the score climbs from 0 to 100](docs/anim/path-to-100.svg)

The page also explains the three records, the SPF 10-lookup limit, DMARC policies and how the score adds up, with animated drawings (they respect *reduce motion* and have a Pause control), and works in light and dark mode and on phones.

> **About the animations in this README.** They show what happens behind the page, not the page itself. Each one is drawn by [`scripts/readme-art.mjs`](scripts/readme-art.mjs) from a **real run of Signet's own code** against a made-up zone (`example.com`, `*.example`): the queries, lookup counts, DER bytes, steps and test counts are what the functions actually returned. A test fails if they drift from the code. With *reduce motion* on, each shows its final frame.

## How to use it

1. Go to **https://ry-ops.github.io/signet/**.
2. Enter the part of your email address after the `@` — `example.com`. (Signet also accepts a URL or a whole email address and trims it down.)
3. *(Optional)* Enter your **DKIM selector**: open a message you sent, find the `DKIM-Signature` header, and copy its `s=` value. Signet tries 40 common selectors on its own, but DNS has no way to list them, so typing yours is the only way to be sure.
4. Press **Check**, then work through **How do I get to 100?** from the top. DNS changes can take up to a day to show everywhere; check again after each one.

**Share a result** with a link: `https://ry-ops.github.io/signet/?domain=example.com&selectors=selector1,google` runs the check as soon as the page opens.

## What each check looks at

### SPF — who may send ([RFC 7208](https://www.rfc-editor.org/rfc/rfc7208))

![Animation: checkSpf expands every include of a fake SPF record into a tree, counting each DNS lookup; the counter passes the limit of 10 at the eleventh lookup and the result is a permerror](docs/anim/spf.svg)

- Finds the `v=spf1` TXT record and flags **more than one** (receivers treat that as an error).
- **Walks every `include` and `redirect`**, recursively, into a tree you can expand on the page, and detects **loops** and includes that point at names with no SPF record (which make the whole check fail).
- **Counts DNS lookups** (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`) against the **limit of 10**, and **"void" lookups** (names that return nothing) against the **limit of 2**. Going over either makes receivers return a permanent error, so SPF fails for *every* message — including real ones. This is the most common silent SPF failure, because each new service you sign up for adds an include, and includes pull in more includes.
- Reads the ending: `-all` (fail) and `~all` (softfail) pass; `?all` and a missing `all` are flagged; **`+all` is a fail** — it lets every server on the internet pass.
- Flags the deprecated `ptr` mechanism, `mx` mechanisms with more than 10 hosts, macros it can't expand, and records over 450 characters (which can push DNS answers past 512 bytes).

### DKIM — the signature ([RFC 6376](https://www.rfc-editor.org/rfc/rfc6376))

![Animation: checkDkim tries 40 common selectors six at a time and finds selector1; rsaKeyBits walks the key's DER structure (SEQUENCE, BIT STRING, INTEGER) and reads 2048 bits](docs/anim/dkim.svg)

- Looks up `<selector>._domainkey.<domain>` for **every selector you typed plus 40 common ones** used by the big providers (Google, Microsoft 365, Proton, Fastmail, Zoho, Mailchimp/Mandrill, SendGrid, HubSpot and more), a few at a time. CNAME-hosted keys are followed and shown.
- **Reads the key size from the key itself**: the base64 `p=` value is decoded and its DER/ASN.1 structure parsed to get the RSA modulus length. Under 1024 bits fails (receivers reject it); under 2048 is flagged as weak. Ed25519 keys are recognised.
- Flags **revoked keys** (empty `p=`) and keys left in **testing mode** (`t=y`), which some receivers treat as unsigned.
- Says plainly when "not found" may only mean "not guessed".

### DMARC — the policy ([RFC 7489](https://www.rfc-editor.org/rfc/rfc7489))

![Animation: a forged message that fails SPF and DKIM reaches a receiver under p=none (delivered), p=quarantine (spam) and p=reject (refused); then checkDmarc confirms the external report address has published permission](docs/anim/dmarc.svg)

- Reads `_dmarc.<domain>`, and if there is none, the record of the **organisational domain** (so `mail.example.com` correctly inherits `example.com`'s policy).
- Explains the **policy** (`p=none` monitors only, `quarantine` sends failures to spam, `reject` refuses them), the **subdomain policy** (`sp=`, flagged when weaker than `p=`), **`pct=`** (applying the policy to only part of failing mail), alignment (`adkim`, `aspf`) and every other tag.
- **Checks report permissions.** If your reports go to *another* domain (a report service, say), that domain must publish `<yourdomain>._report._dmarc.<theirdomain>` (or a wildcard) or receivers won't send the reports. Signet looks it up for every outside address.

### Delivery extras

| Record | What it's for | Scored? |
| --- | --- | --- |
| **MX** | Which servers accept mail for the domain. Recognises **null MX** ([RFC 7505](https://www.rfc-editor.org/rfc/rfc7505)) for domains that never receive mail, and shows whether the resolver validated the answers with **DNSSEC**. | No |
| **TLS-RPT** ([RFC 8460](https://www.rfc-editor.org/rfc/rfc8460)) | `_smtp._tls` record: other servers send you daily reports when they can't deliver to you securely. | 5 points |
| **MTA-STS** ([RFC 8461](https://www.rfc-editor.org/rfc/rfc8461)) | `_mta-sts` record plus a policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`: senders must use encrypted, verified connections to your MX hosts. | 5 points |
| **BIMI** | `default._bimi` record pointing at an SVG logo that some inboxes show next to your mail. Needs DMARC at quarantine/reject. | No |

When one is missing, Signet shows a **How to add it** guide. For MTA-STS it writes the policy file for you, filled in with your actual MX hosts, starting in `mode: testing` so nothing is refused until TLS-RPT reports show it's safe.

## How the score works

The score is **100 points split into 14 small, named checks**, so every missing point has a reason and a fix. Nothing is weighted by guesswork; the whole table is on the page under *How the 100 points add up*, and lives in [`site/js/score.js`](site/js/score.js).

| Area | Check | Points |
| --- | --- | ---: |
| **SPF** (25) | An SPF record exists | 10 |
| | Within 10 DNS lookups and 2 void lookups | 5 |
| | Ends in `-all` or `~all` | 5 |
| | Clean: no `ptr`, no broken includes, no void lookups, not too long | 5 |
| **DKIM** (25) | A DKIM key was found | 15 |
| | Every key is 2048 bits or stronger | 10 |
| **DMARC** (40) | A DMARC record exists | 10 |
| | Reports go somewhere that has permission to receive them (`rua`) | 5 |
| | Policy applies to all failing mail (`pct` absent or 100) | 5 |
| | Subdomain policy is no weaker than the main one (`sp`) | 5 |
| | Policy is `quarantine` or `reject` | 10 |
| | Policy is `reject` | 5 |
| **Extras** (10) | TLS-RPT record | 5 |
| | MTA-STS record with an `id` | 5 |

Grades: **A** 90+, **B** 75+, **C** 60+, **D** 40+, **F** below 40.

A few rules keep it fair:

- **Domains that never send mail** (null MX) get the DKIM and extras points automatically, and are steered to `-all` and `p=reject` — the right setup for a parked domain.
- **Failed lookups aren't counted as failures.** If DNS doesn't answer, that check is shown as *couldn't check*, not zero.
- **Steps come in a safe order.** Everything that makes your real mail pass comes first; `p=quarantine` and `p=reject` come last, with a warning to read a couple of weeks of DMARC reports before each. Records **chain**: each step shows the record as it should read *after* the steps before it, so you never paste a record that undoes an earlier fix.
- **The SPF suggestion knows your provider.** If your MX points at Google Workspace, Microsoft 365, Zoho, Fastmail, Proton or iCloud, the suggested record already includes that provider.
- **The MTA-STS points come from the DNS record**, because a browser can't read the policy file (see below). The guide still walks you through hosting the file.

## How it works under the hood

```
 you type a domain
        │
        ▼
 makeResolver ── DNS over HTTPS (JSON) ──▶ Cloudflare 1.1.1.1 ─(fails)─▶ Google 8.8.8.8 ─(fails)─▶ optional Worker
        │
        ├─▶ checkSpf ──────┐
        ├─▶ checkDkim ─────┤
        ├─▶ checkDmarc ────┤      all seven run in parallel
        ├─▶ checkMx ───────┼──▶ scoreReport ──▶ extrasGuide ──▶ your report
        ├─▶ checkMtaStsDns ┤
        ├─▶ checkTlsRpt ───┤
        └─▶ checkBimiDns ──┘
```

1. **DNS from the browser.** Public resolvers answer DNS questions over HTTPS with JSON (`https://cloudflare-dns.com/dns-query?name=…&type=TXT`, `Accept: application/dns-json`). [`site/js/dns.js`](site/js/dns.js) asks Cloudflare first, falls back to Google, and — only if you've configured one — the optional Worker. Each lookup has an 8-second timeout and answers are cached for the run, so an SPF tree that includes the same name twice costs one request. TXT answers are unquoted and joined the way mail servers do it (multi-string records, `\ddd` escapes).
2. **Seven checks in parallel.** [`spf.js`](site/js/spf.js), [`dkim.js`](site/js/dkim.js), [`dmarc.js`](site/js/dmarc.js) and [`extras.js`](site/js/extras.js) are plain ES modules with no dependencies. Each returns structured findings (`pass` / `warn` / `fail`, a plain-words explanation and a fix).
3. **Scoring.** [`score.js`](site/js/score.js) turns the findings into the 14 checks above, decides which steps are needed and in what order, and builds each suggested record by editing what you already have (rewriting the SPF ending, setting a single DMARC tag) rather than writing a generic template.
4. **Rendering.** [`app.js`](site/js/app.js) draws the report with plain DOM calls — no framework. Everything is static: the page is generated once by [`scripts/page.py`](scripts/page.py) (drawings in [`scripts/art.py`](scripts/art.py)) and [`scripts/build.mjs`](scripts/build.mjs) inlines the styles for GitHub Pages.

The flow above is also drawn on the page, with every box labelled by the real function name and how many tests call it:

![Animation: example.com flows into makeResolver, fans out to the seven checks running at once, and joins in scoreReport and extrasGuide; each box shows how many tests cover it, 67 in all](docs/anim/under-the-hood.svg)

### The helper Worker

![Animation: the browser is blocked by CORS when it asks mta-sts.example.com for its policy; the helper Worker fetches it with redirect manual and returns the parsed policy; a policy URL that redirects is refused, as RFC 8461 requires](docs/anim/helper.svg)

A page on `github.io` can't read files from other sites unless they send CORS headers, and MTA-STS policy files and BIMI logos almost never do. [`worker/`](worker/) is a small Cloudflare Worker that fills that gap:

| Endpoint | What it does |
| --- | --- |
| `GET /mta-sts?domain=…` | Fetches and parses the MTA-STS policy file — refusing redirects, as RFC 8461 requires, capped at 64 KB |
| `GET /bimi?domain=…` | Looks up the BIMI record itself, downloads the SVG (32 KB cap) and checks the SVG Tiny PS rules |
| `GET /dns?name=…&type=…` | DNS JSON fallback for browsers that block both public resolvers |
| `GET /health` | Lists the endpoints |

Signet's own copy runs at **https://signet-api.ry-ops.dev** and only answers browsers on the github.io site. It stores nothing (no KV, D1 or R2, logs off) and limits browser callers with `ALLOWED_ORIGINS`. It isn't an open proxy: the MTA-STS URL is built from a validated domain name, and the one URL it reads from DNS, the BIMI logo, is fetched only over https on a domain name (no IP addresses, ports or logins), with every redirect checked the same way, an 8-second deadline that covers the whole download, a 32 KB cap, and nothing returned unless it is an SVG. Everything else on the page works without it.

**Run your own** — for a fork, or just to have one — in one click:

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ry-ops/signet/tree/main/worker)

It asks for `ALLOWED_ORIGINS` (your site's origin) during setup. Wrangler steps and details: [worker/README.md](worker/README.md).

## Why it's built this way

The full reasoning is in [ADR-001](docs/adr/ADR-001-browser-first.md). In short:

- **Browser-first, because everything important is public DNS.** SPF, DKIM, DMARC, MX, TLS-RPT, MTA-STS and BIMI are all DNS records, and browsers can query DNS directly over HTTPS. A server would add cost, a privacy question and something to keep running, and buy nothing.
- **Static hosting on GitHub Pages.** No database, no accounts, no build service: the deploy is a folder of files. It can't go down for lack of a server, and anyone can audit exactly what runs.
- **No dependencies.** The whole site is about 1,400 lines of plain JavaScript. Nothing to update, nothing in the supply chain, and the same modules run in the browser and in Node's built-in test runner.
- **Plain words over jargon.** Every finding says what happens to your mail, not just which tag is wrong — "SPF fails for every message", not "permerror".
- **Fixes over grades.** A score is only useful if each missing point comes with the record that earns it, in an order that won't break your mail.
- **Cautious about real mail.** Signet never suggests `quarantine` or `reject` before everything else passes, starts MTA-STS in `testing`, and tells you to read reports before tightening anything.

## What it can't check

- **STARTTLS on your mail servers.** That needs a raw SMTP connection on port 25. Browsers can't open raw connections, and Cloudflare Workers block outbound port 25. It would need a small VM somewhere — a separate decision, not taken.
- **The MTA-STS policy file and BIMI logo on a copy of the site with no helper Worker** (CORS; see above).
- **Every DKIM selector.** DNS can't list them; Signet tries 40 common ones plus whatever you type.
- **Whether mail actually passes.** Signet checks the published records, not a sent message. To see real results, send yourself a message at Gmail or Outlook and look at its headers (`Authentication-Results`), and read your DMARC reports.
- **Unusual public suffixes.** The organisational-domain lookup for DMARC uses a short heuristic, not the full Public Suffix List; `example.com` and `example.co.uk` work, rare suffixes may not.

## Privacy

- DNS lookups go **from your browser to Cloudflare's or Google's public DNS**.
- When a domain publishes MTA-STS or BIMI, the page asks the [helper Worker](#the-helper-worker) to fetch the policy file or logo, sending it **only the domain name**. The helper is also the last DNS fallback if both public resolvers fail. It has no storage and its logs are off.
- **Nothing about your lookups is stored**: no cookies, no analytics, no accounts. Your browser's local storage keeps only your theme and motion settings and a cached GitHub star count.
- The only other request the page makes is GitHub's public API, for the star count.
- The page carries a **Content Security Policy** that allows exactly those connections (the two resolvers, the helper and GitHub's API), its own scripts plus one hashed inline script, and nothing else. Everything read from DNS goes into the page as text, never as HTML, and a BIMI logo is shown only as an image.

## Tests

![Animation: npm test runs nine test files; each test lights a square as it passes, until every test has passed](docs/anim/tests.svg)

```sh
npm test        # node --test, no dependencies to install
```

**90 tests in 9 files** cover every exported function — all 42 of them — and keep the README animations in step with the code. The checks run against a fake DNS zone ([`test/zone.mjs`](test/zone.mjs)), so tests are fast, offline and exact about edge cases: lookup counting, void lookups, include loops, RSA key sizes, revoked and testing keys, DMARC inheritance and report permissions, null MX, the score and the order of steps, and the Worker's redirect and size limits.

The page shows the number of tests per function, worked out by [`scripts/testcounts.mjs`](scripts/testcounts.mjs) (run it on its own for the full list). Two guard tests keep that honest: `npm test` **fails if the page's counts are out of date**, and **fails if any exported function has no test**.

CI runs the tests and a syntax check of the site and Worker on every pull request and push. The Pages deploy runs the tests again before publishing.

## Run it, change it, deploy it

```sh
npm test                          # unit and page tests
npm run serve                     # http://localhost:8080, unbuilt (styles linked)
node scripts/build.mjs _site      # exactly what GitHub Pages serves (styles inlined)
```

- **Page text and layout** live in [`scripts/page.py`](scripts/page.py), drawings in [`scripts/art.py`](scripts/art.py). Edit those, then regenerate: `python3 scripts/page.py site` (writes `site/index.html` and `site/404.html`).
- **After adding tests**, run `python3 scripts/page.py site` again so the page's counts match, or `npm test` will remind you.
- **Social card:** `scripts/og.svg` is the source of `site/og.png` (`rsvg-convert -w 1200 -h 630 scripts/og.svg -o site/og.png`).
- **Settings** (name, repo, helper Worker URL) are in [`site/js/config.js`](site/js/config.js).
- **Deploy the site:** merging to `main` publishes it through [`.github/workflows/pages.yml`](.github/workflows/pages.yml).
- **Deploy the helper:** the Deploy to Cloudflare button above, or `npx wrangler deploy` in `worker/`.
- **Social preview:** `scripts/social-preview.html` is the source of [`docs/social-preview.png`](docs/social-preview.png), the image GitHub shows when the repo is shared.

## Repository layout

```
site/                  the static site (scripts/build.mjs turns it into what Pages serves)
  index.html, 404.html generated by scripts/page.py; don't edit by hand
  js/dns.js            DNS-over-HTTPS client: Cloudflare, then Google, then the helper Worker
  js/spf.js            SPF parsing, include/redirect walking, lookup and void-lookup counting
  js/dkim.js           selector scan, DKIM tag parsing, RSA key-size reading from DER
  js/dmarc.js          DMARC parsing, organisational-domain fallback, report-permission checks
  js/extras.js         MX (incl. null MX, DNSSEC flag), MTA-STS, TLS-RPT and BIMI records
  js/score.js          the 100-point score, the ordered steps and the ready-to-paste records
  js/app.js            renders the report
  js/site.js           page behaviour: theme, motion, star count
  js/config.js         name, repo and helper Worker URL
  llms.txt             a short description for AI tools; llms-full.txt has everything on one page
worker/                helper Cloudflare Worker (MTA-STS file, BIMI logo, DNS fallback); one-click deploy
scripts/               page generator, drawings, README animations, build, test counter, social card source
test/                  node --test suites and the fake DNS zone
docs/adr/              decisions (ADR-001: browser-first)
docs/anim/             the animated SVGs in this README (made by scripts/readme-art.mjs)
docs/social-preview.png the repo's social preview image
```

## FAQ

### Is Signet free?

Yes. Signet is free, needs no sign-up, and its source code is MIT licensed on GitHub, so you can read exactly what it does or run your own copy.

### What do SPF, DKIM and DMARC each do?

SPF lists the servers allowed to send mail for your domain. DKIM signs each message with a key you publish, so receivers can tell it really came from you and wasn't changed. DMARC ties both to the address people see in the From line, tells receivers what to do when both fail, and sends you reports.

### What is the SPF 10-lookup limit?

RFC 7208 allows at most 10 DNS lookups while checking SPF. Every include, a, mx, ptr, exists and redirect counts, including the ones inside the records you include. Go over and receivers return a permanent error, so SPF fails for every message. Signet expands every include and counts them.

### Why can't Signet find my DKIM key?

DKIM keys live at selector._domainkey.yourdomain, and DNS has no way to list selectors. Signet tries 40 names that big mail providers use. If yours is different, enter the s= value from the DKIM-Signature header of a message you sent.

### Which DMARC policy should I use?

Start at p=none with a rua= address so you get reports. Once the reports show your real senders passing, move to p=quarantine, then p=reject. Gmail and Yahoo ask bulk senders for at least p=none.

### What is the difference between p=quarantine and p=reject?

Both tell receivers what to do with mail that fails SPF and DKIM for your From address. quarantine sends it to spam; reject refuses it outright. Move to quarantine once your DMARC reports show your real senders passing, then to reject after a few weeks of clean reports.

### Should SPF end in ~all or -all?

Either earns full points. With DMARC at quarantine or reject, ~all is the common choice, because DMARC decides what happens and some receivers reject forwarded mail on -all alone. Use -all for domains that never send mail, and it is fine for most domains once DMARC is at reject.

### Do Gmail and Yahoo require SPF, DKIM and DMARC?

Yes, for bulk senders. Since February 2024, Gmail and Yahoo require domains that send them about 5,000 or more messages a day to have SPF and DKIM passing, a DMARC record of at least p=none, and a From address that aligns. Smaller senders still need SPF or DKIM, and every sender is safer with all three.

### How do I get my score to 100?

Check your domain, then work down the list under How do I get to 100? in the report. Each step says how many points it is worth and gives the exact record to paste. Do them in order: the DMARC policy steps come last because they change what happens to real mail.

### Does Signet keep the domains I check?

No. Your browser asks Cloudflare's public DNS, or Google's if that fails, directly. Signet has no database, no accounts and no logs. Browsers can't read files from other sites, so when a domain publishes MTA-STS or BIMI, a small Signet helper fetches the policy file or logo; it receives only the domain name and stores nothing.

More questions, with longer answers, are in the [wiki FAQ](https://github.com/ry-ops/signet/wiki/FAQ).

## Support

If Signet saved you time: [GitHub Sponsors](https://github.com/sponsors/ry-ops) or [Ko-fi](https://ko-fi.com/ryops). Issues and pull requests are welcome. Found a security problem? Please report it privately: see [SECURITY.md](SECURITY.md).

Made by Ryan under the ry-ops name. More at [ry-ops.dev](https://ry-ops.dev). MIT licensed.
