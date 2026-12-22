# Signet helper Worker

Browsers can't read files from other sites unless those sites send CORS headers, and MTA-STS policy files and BIMI logos almost never do. This small Cloudflare Worker fetches them for the Signet page, and is the last DNS fallback for browsers that block Cloudflare's and Google's public DNS.

Signet's own copy runs at **https://signet-api.ry-ops.dev** and only answers browsers on `https://ry-ops.github.io`.

## Deploy your own in one click

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ry-ops/signet/tree/main/worker)

The button copies this folder into a new repository on your GitHub or GitLab account, deploys it to your Cloudflare account, and sets up builds so each push redeploys. During setup it asks for one value:

| Variable | What to put |
| --- | --- |
| `ALLOWED_ORIGINS` | The site(s) allowed to call it from a browser, comma-separated, e.g. `https://you.github.io`. The default is Signet's own site, so change it to yours. `*` allows any site. |

Then put your Worker's URL in `site/js/config.js` as `workerUrl` on your copy of the site.

## Or deploy with Wrangler

```sh
cd worker
npx wrangler login
npx wrangler deploy
```

Set `ALLOWED_ORIGINS` in `wrangler.toml` (or in the dashboard under the Worker's **Settings → Variables**) to your site's origin.

## What it does, and doesn't

It stores nothing: no KV, D1, R2 or Durable Objects, and logs are off. It only fetches:

- `https://mta-sts.<domain>/.well-known/mta-sts.txt`, refusing redirects (RFC 8461), capped at 64 KB
- the BIMI logo named in `default._bimi.<domain>` (looked up by the Worker itself, `https://` only, 32 KB cap)
- Cloudflare's DNS JSON API, for `TXT`, `MX`, `A`, `AAAA` and `CNAME` only

It never fetches a URL you give it, so it can't be used as an open proxy.

## Endpoints

| Path | What it does |
| --- | --- |
| `GET /mta-sts?domain=example.com` | Fetches and parses the MTA-STS policy (no redirects, 64 KB cap) |
| `GET /bimi?domain=example.com` | Looks up BIMI, downloads the SVG (32 KB cap), checks the Tiny PS rules |
| `GET /dns?name=example.com&type=TXT` | DNS JSON passthrough |
| `GET /health` | Lists the endpoints |

There is no SMTP/STARTTLS check: Cloudflare Workers can't open outbound connections on port 25.
