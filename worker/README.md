# Signet Worker (optional)

The Signet site works without this. Deploy it only if you want the MTA-STS
policy file and BIMI logo checks, or a DNS fallback for browsers that block
Cloudflare's and Google's public DNS.

It stores nothing. It only fetches:

- `https://mta-sts.<domain>/.well-known/mta-sts.txt`
- the BIMI logo named in `default._bimi.<domain>` (looked up by the Worker itself)
- Cloudflare's DNS JSON API, for `TXT`, `MX`, `A`, `AAAA` and `CNAME` only

## Deploy

```sh
cd worker
npx wrangler login
npx wrangler deploy
```

Then:

1. In `wrangler.toml`, set `ALLOWED_ORIGINS = "https://ry-ops.github.io"` and deploy again.
2. Put the Worker's URL in `site/js/config.js` as `workerUrl` and merge that change.

## Endpoints

| Path | What it does |
| --- | --- |
| `GET /mta-sts?domain=example.com` | Fetches and parses the MTA-STS policy (no redirects, 64 KB cap) |
| `GET /bimi?domain=example.com` | Looks up BIMI, downloads the SVG (32 KB cap), checks the Tiny PS rules |
| `GET /dns?name=example.com&type=TXT` | DNS JSON passthrough |
| `GET /health` | Lists the endpoints |

There is no SMTP/STARTTLS check: Cloudflare Workers can't open outbound
connections on port 25.
