# Security policy

Signet is a static page on GitHub Pages plus a small helper Cloudflare Worker (`signet-api.ry-ops.dev`). Only the current `main` branch, the live site and the live helper are supported; fixes ship there.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability** ([direct link](https://github.com/ry-ops/signet/security/advisories/new)). Don't open a public issue for anything that could be abused.

Helpful to include: what you found, how to reproduce it (a domain or DNS records that trigger it, if any), and what an attacker could do with it.

You can expect an acknowledgement within a few days. Once a fix is live you'll be credited in the advisory, unless you'd rather not be.

## In scope

- The page: anything that lets DNS data, a URL parameter or a helper response run script, change the page, or send data somewhere unexpected.
- The helper Worker: fetching URLs it shouldn't (it must not act as an open proxy), bypassing its size or time limits, or answering origins outside `ALLOWED_ORIGINS`.
- The repository's workflows: anything that lets a pull request or issue run code with write access.

## Out of scope

- Results you disagree with for a domain's records: please open a normal issue.
- Rate limiting or volume against the public DNS resolvers or the helper.
- Findings that need a compromised browser, extension or device.

## How the project protects itself

- `main` accepts changes only through pull requests with signed commits, passing tests and CodeQL, and no high-severity code scanning alerts.
- Workflows use GitHub-owned actions pinned to full commit SHAs, with read-only tokens by default; Dependabot keeps them current.
- Secret scanning with push protection, Dependabot alerts and security updates, and private vulnerability reporting are on.
- The page carries a Content Security Policy, and every piece of DNS data is inserted as text, never as HTML. Details: [Privacy and Security](https://github.com/ry-ops/signet/wiki/Privacy-and-Security).
