# Writes site/index.html and site/404.html. Run: python3 scripts/page.py site
import json, html, sys, subprocess, os, hashlib, base64, re
sys.path.insert(0, __import__('os').path.dirname(__file__))
import art

SITE = "https://ry-ops.github.io/signet/"
REPO = "https://github.com/ry-ops/signet"
SLUG = "ry-ops/signet"
BRAND_URL = "https://ry-ops.dev"
TITLE = "Signet: free SPF, DKIM and DMARC checker, scored out of 100"
DESC = "Free SPF, DKIM and DMARC checker that runs in your browser. It counts SPF lookups, finds DKIM keys, explains your DMARC policy, checks MTA-STS, TLS-RPT and BIMI, and gives the exact DNS records to reach 100."
UPDATED = "2026-12-22"
WIKI = "https://github.com/ry-ops/signet/wiki"
# The one inline script: applies the saved theme and motion setting before first paint.
THEME_JS = 'try{var t=localStorage.getItem("theme");if(t)document.documentElement.dataset.theme=t;if(localStorage.getItem("motion")==="off")document.documentElement.classList.add("still")}catch(e){}document.documentElement.classList.add("js")'

def csp():
    """Content Security Policy for the page. GitHub Pages can't send headers, so it goes in a meta tag.
    Scripts: our own files plus the theme script above, by hash. Connections: the two public DNS
    resolvers, the helper Worker from config.js, and GitHub's API for the star count."""
    cfg = open(os.path.join(os.path.dirname(__file__), "..", "site", "js", "config.js"), encoding="utf-8").read()
    m = re.search(r"workerUrl:\s*'([^']*)'", cfg)
    worker = m.group(1).rstrip("/") if m and m.group(1) else ""
    digest = base64.b64encode(hashlib.sha256(THEME_JS.encode()).digest()).decode()
    connect = " ".join(x for x in ["https://cloudflare-dns.com", "https://dns.google", worker, "https://api.github.com"] if x)
    return ("default-src 'none'; "
            f"script-src 'self' 'sha256-{digest}'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; "
            f"connect-src {connect}; "
            "base-uri 'none'; form-action 'self'")

STAR = '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8L3.5 9.7l5.9-.9z"/></svg>'
SUN = ('<svg class="sun ico" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="4.5"/>'
       '<path d="M12 2v2.5M12 19.5V22M2 12h2.5M19.5 12H22M4.9 4.9l1.8 1.8M17.3 17.3l1.8 1.8M4.9 19.1l1.8-1.8M17.3 6.7l1.8-1.8"/></svg>')
MOON = '<svg class="moon ico" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z"/></svg>'

FAQ = [
 ("What do SPF, DKIM and DMARC each do?",
  "SPF lists the servers allowed to send mail for your domain. DKIM signs each message with a key you publish, so receivers can tell it really came from you and wasn't changed. DMARC ties both to the address people see in the From line, tells receivers what to do when both fail, and sends you reports."),
 ("What is the SPF 10-lookup limit?",
  "RFC 7208 allows at most 10 DNS lookups while checking SPF. Every include, a, mx, ptr, exists and redirect counts, including the ones inside the records you include. Go over and receivers return a permanent error, so SPF fails for every message. Signet expands every include and counts them."),
 ("Why can't Signet find my DKIM key?",
  "DKIM keys live at selector._domainkey.yourdomain, and DNS has no way to list selectors. Signet tries 40 names that big mail providers use. If yours is different, enter the s= value from the DKIM-Signature header of a message you sent."),
 ("Which DMARC policy should I use?",
  "Start at p=none with a rua= address so you get reports. Once the reports show your real senders passing, move to p=quarantine, then p=reject. Gmail and Yahoo ask bulk senders for at least p=none."),
 ("How do I get my score to 100?",
  "Check your domain, then work down the list under How do I get to 100? in the report. Each step says how many points it is worth and gives the exact record to paste. Do them in order: the DMARC policy steps come last because they change what happens to real mail."),
 ("How do I add MTA-STS, TLS-RPT and BIMI?",
  "Check your domain and open the Delivery extras card in the report. Each missing one has a How to add it block with the records to publish, filled in with your MX hosts. Add TLS-RPT first: it is one TXT record, and its reports tell you when MTA-STS is safe to switch from testing to enforce. MTA-STS also needs a small policy file served over HTTPS at mta-sts.yourdomain. Each is worth 5 points. BIMI shows your logo in some inboxes and doesn't change the score; it needs DMARC at quarantine or reject first, and Gmail and Apple Mail also need a logo certificate."),
 ("Does Signet keep the domains I check?",
  "No. Your browser asks Cloudflare's public DNS, or Google's if that fails, directly. Signet has no database, no accounts and no logs. Browsers can't read files from other sites, so when a domain publishes MTA-STS or BIMI, a small Signet helper fetches the policy file or logo; it receives only the domain name and stores nothing."),
 ("Is Signet free?",
  "Yes. Signet is free, needs no sign-up, and its source code is MIT licensed on GitHub, so you can read exactly what it does or run your own copy."),
 ("Do Gmail and Yahoo require SPF, DKIM and DMARC?",
  "Yes, for bulk senders. Since February 2024, Gmail and Yahoo require domains that send them about 5,000 or more messages a day to have SPF and DKIM passing, a DMARC record of at least p=none, and a From address that aligns. Smaller senders still need SPF or DKIM, and every sender is safer with all three."),
 ("Should SPF end in ~all or -all?",
  "Either earns full points. With DMARC at quarantine or reject, ~all is the common choice, because DMARC decides what happens and some receivers reject forwarded mail on -all alone. Use -all for domains that never send mail, and it is fine for most domains once DMARC is at reject."),
 ("What is the difference between p=quarantine and p=reject?",
  "Both tell receivers what to do with mail that fails SPF and DKIM for your From address. quarantine sends it to spam; reject refuses it outright. Move to quarantine once your DMARC reports show your real senders passing, then to reject after a few weeks of clean reports."),
 ("What can't Signet check?",
  "It can't connect to your mail servers to test encryption (STARTTLS), because browsers can't open those connections and Cloudflare Workers can't use port 25. It also can't see how one particular message was signed; the Authentication-Results header of a received message shows that."),
]
HOWTO = [
 ("Enter the domain", "Type the part after the @ in your email address, like example.com."),
 ("Add your DKIM selector", "Optional. Copy the s= value from the DKIM-Signature header of a message you sent."),
 ("Press Check", "Signet looks up the records with public DNS and grades SPF, DKIM and DMARC."),
 ("Work toward 100", "Follow the steps in order; each gives the exact DNS record to paste."),
]
SCORE = [('SPF', 'One valid SPF record', 10), ('SPF', 'Within 10 lookups', 5), ('SPF', 'Ends in ~all or -all', 5), ('SPF', 'No ptr, no empty lookups', 5), ('DKIM', 'A DKIM key found', 15), ('DKIM', 'Keys 2048-bit, not in testing', 10), ('DMARC', 'One valid DMARC record', 10), ('DMARC', 'Reports requested and allowed', 5), ('DMARC', 'Policy on all mail (pct=100)', 5), ('DMARC', 'Subdomains not weaker', 5), ('DMARC', 'Policy quarantine or reject', 10), ('DMARC', 'Policy reject', 5), ('Extras', 'TLS-RPT published', 5), ('Extras', 'MTA-STS published', 5)]

PIPE = [
 ("Your browser", "The checks run here. No database, no accounts, no logs.", False),
 ("Public DNS", "Cloudflare's 1.1.1.1 answers, with Google's as a backup.", False),
 ("SPF", "Every include is expanded and every lookup counted.", True),
 ("DKIM", "Your selectors plus 40 common ones; key size read from the key.", True),
 ("DMARC", "Every tag read; outside report addresses checked for permission.", True),
 ("Grade", "A score out of 100, with the steps and records to reach 100.", False),
]

def esc(s): return html.escape(s, quote=True)

def test_counts():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return json.loads(subprocess.check_output(["node", "scripts/testcounts.mjs"], cwd=root))

def tests_block(tc):
    by = {f["fn"]: f["tests"] for f in tc["functions"] if not f["module"].startswith("worker/")}
    rows = "".join(f'<tr><th scope="row"><code>{f["fn"]}</code></th><td>{f["module"]}</td><td class="num">{f["tests"]}</td></tr>' for f in tc["functions"])
    n = len(tc["functions"])
    return by, (f'<p class="intro tests-line">Signet has <b data-tests="{tc["total"]}">{tc["total"]} tests</b> in {len(tc["files"])} files. '
                f'All <span data-fns="{n}">{n}</span> exported functions have at least one, and the tests fail if a new function arrives without one.</p>'
                f'<details class="opt"><summary>Every function and its tests</summary><div>'
                f'<table class="tbl stack fntbl"><caption>Tests that call each function, directly or through a test helper</caption>'
                f'<thead><tr><th scope="col">Function</th><th scope="col">File</th><th scope="col" class="num">Tests</th></tr></thead>'
                f'<tbody>{rows}</tbody></table></div></details>')

def ld():
    org = {"@type": "Organization", "@id": BRAND_URL + "/#org", "name": "ry-ops", "url": BRAND_URL,
           "logo": SITE + "ry-ops.png", "sameAs": ["https://github.com/ry-ops"], "founder": {"@type": "Person", "name": "Ryan"}}
    site = {"@type": "WebSite", "@id": SITE + "#site", "name": "Signet", "url": SITE, "publisher": {"@id": org["@id"]}}
    page = {"@type": "WebPage", "@id": SITE + "#page", "url": SITE, "name": TITLE, "description": DESC, "isPartOf": {"@id": site["@id"]},
            "about": {"@id": SITE + "#app"}, "author": {"@id": org["@id"]}, "publisher": {"@id": org["@id"]},
            "primaryImageOfPage": SITE + "og.png", "breadcrumb": {"@id": SITE + "#crumbs"}, "dateModified": UPDATED, "inLanguage": "en",
            "keywords": "SPF checker, DKIM checker, DMARC checker, email authentication, MTA-STS, TLS-RPT, BIMI, SPF lookup limit, email spoofing"}
    crumbs = {"@type": "BreadcrumbList", "@id": SITE + "#crumbs", "itemListElement": [
        {"@type": "ListItem", "position": 1, "name": "ry-ops", "item": BRAND_URL},
        {"@type": "ListItem", "position": 2, "name": "Signet", "item": SITE}]}
    app = {"@type": "SoftwareApplication", "@id": SITE + "#app", "name": "Signet", "url": SITE,
           "applicationCategory": "DeveloperApplication", "operatingSystem": "Any web browser",
           "description": DESC, "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
           "author": {"@id": org["@id"]}, "publisher": {"@id": org["@id"]},
           "isAccessibleForFree": True, "screenshot": SITE + "og.png", "softwareHelp": {"@type": "CreativeWork", "url": WIKI}, "sameAs": [REPO, WIKI],
           "featureList": ["SPF lookup counting with include expansion", "DKIM key discovery and key size", "DMARC policy and report permission checks", "MX, MTA-STS, TLS-RPT and BIMI records", "MTA-STS policy file and BIMI logo checks", "A score out of 100 with an A to F grade", "Steps in a safe order with ready-to-paste DNS records"]}
    code = {"@type": "SoftwareSourceCode", "@id": SITE + "#code", "name": "Signet source code", "codeRepository": REPO,
            "programmingLanguage": "JavaScript", "license": "https://opensource.org/licenses/MIT", "author": {"@id": org["@id"]}, "targetProduct": {"@id": app["@id"]}}
    faq = {"@type": "FAQPage", "@id": SITE + "#faq", "mainEntity": [
        {"@type": "Question", "name": q, "acceptedAnswer": {"@type": "Answer", "text": a}} for q, a in FAQ]}
    how = {"@type": "HowTo", "@id": SITE + "#howto", "name": "How to check a domain's SPF, DKIM and DMARC with Signet",
           "step": [{"@type": "HowToStep", "position": i+1, "name": n, "text": t} for i, (n, t) in enumerate(HOWTO)]}
    blob = json.dumps({"@context": "https://schema.org", "@graph": [org, site, page, crumbs, app, code, faq, how]}, ensure_ascii=False)
    return '<script type="application/ld+json">' + blob.replace("</", "<\\/") + "</script>"

def share():
    from urllib.parse import quote
    u, t = quote(SITE, safe=""), quote("Signet checks any domain's SPF, DKIM and DMARC in the browser", safe="")
    links = [("X", f"https://x.com/intent/tweet?text={t}&url={u}"), ("LinkedIn", f"https://www.linkedin.com/sharing/share-offsite/?url={u}"),
             ("Bluesky", f"https://bsky.app/intent/compose?text={t}%20{u}"), ("Hacker News", f"https://news.ycombinator.com/submitlink?u={u}&t={t}"),
             ("Reddit", f"https://www.reddit.com/submit?url={u}&title={t}")]
    a = "".join(f'<a href="{esc(h)}" target="_blank" rel="noopener noreferrer">{n}<span class="sr"> (opens in a new tab)</span></a>' for n, h in links)
    return (f'<aside class="share" aria-label="Share this page"><span class="lbl">Share</span>{a}'
            f'<button class="copylink" type="button" data-url="{SITE}">Copy link</button>'
            f'<button class="native" type="button" data-url="{SITE}">Share…</button>'
            f'<a class="star" href="{REPO}">{STAR}Star on GitHub<span class="n" data-stars="{SLUG}"></span></a></aside>')

def head(title=TITLE, desc=DESC, url=SITE, robots="index, follow, max-image-preview:large, max-snippet:-1", graph=True):
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp()}">
<meta name="referrer" content="strict-origin-when-cross-origin">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="{esc(desc)}">
<link rel="canonical" href="{url}">
<meta name="robots" content="{robots}">
<meta name="author" content="ry-ops">
<meta name="color-scheme" content="light dark">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f2f0e9">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#181715">
<meta property="og:type" content="website">
<meta property="og:site_name" content="Signet by ry-ops">
<meta property="og:locale" content="en_US">
<meta property="og:title" content="{esc(title)}">
<meta property="og:description" content="{esc(desc)}">
<meta property="og:url" content="{url}">
<meta property="og:image" content="{SITE}og.png">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="Signet: can someone send mail as you? SPF, DKIM and DMARC checked in your browser. ry-ops.dev">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="{esc(title)}">
<meta name="twitter:description" content="{esc(desc)}">
<meta name="twitter:image" content="{SITE}og.png">
<meta name="twitter:image:alt" content="Signet: SPF, DKIM and DMARC checked in your browser">
<link rel="icon" href="favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" href="ry-ops.png">
<link rel="author" href="{BRAND_URL}">
<link rel="alternate" type="text/plain" title="llms.txt" href="llms.txt">
<link rel="preload" href="fonts/schibsted-grotesk-latin-wght-normal.woff2" as="font" type="font/woff2" crossorigin>
<script>{THEME_JS}</script>
{ld() if graph else ""}
<link rel="stylesheet" href="styles.css" data-inline>
<script src="js/site.js" defer></script>
</head>"""

def header(home="./"):
    links = [("#check", "Check", False), ("#what", "What they do", True), ("#spf-limit", "SPF limit", True), ("#dmarc", "DMARC", True), ("#score", "Score", True), ("#how", "How it works", True), ("#faq", "FAQ", False)]
    items = "\n".join(f'<li{" class=opt" if o else ""}><a href="{home if home!="./" else ""}{h}">{l}</a></li>' for h, l, o in links)
    return f"""<body>
<a class="skip" href="#main">Skip to content</a>
<header class="top">
<div class="wrap">
<a class="by" href="{BRAND_URL}" title="ry-ops.dev">{art.ryops("mark", "ry-ops")}</a>
<span class="sep" aria-hidden="true">/</span>
<a class="brand" href="{home}">Signet</a>
<nav aria-label="Main"><ul>
{items}
</ul></nav>
<a class="star" href="{REPO}" title="Star Signet on GitHub">{STAR}<span class="w">Star</span><span class="n" data-stars="{SLUG}"></span></a>
<button class="toggle" type="button" aria-label="Dark theme" aria-pressed="false">{SUN}{MOON}</button>
</div>
</header>"""

def footer():
    tools = [("Check a domain", "#check"), ("What they do", "#what"), ("The SPF lookup limit", "#spf-limit"), ("DMARC policies", "#dmarc"), ("How the score works", "#score"), ("FAQ", "#faq")]
    proj = [("Source on GitHub", REPO), ("How it's built (ADR-001)", REPO + "/blob/main/docs/adr/ADR-001-browser-first.md"), ("Optional Worker", REPO + "/blob/main/worker/README.md"), ("Report a problem", REPO + "/issues")]
    mach = [("llms.txt", "llms.txt"), ("llms-full.txt", "llms-full.txt"), ("sitemap.xml", "sitemap.xml")]
    col = lambda t, ls: f'<div><h2>{t}</h2><ul>' + "".join(f'<li><a href="{h}">{n}</a></li>' for n, h in ls) + '</ul></div>'
    return f"""<footer>
<div class="wrap">
{share()}
<div class="cols">
<div class="me">
<a class="by big" href="{BRAND_URL}">{art.ryops("mark")}<span>ry-ops</span></a>
<p>Hi, I'm Ryan, and ry-ops is the name I make things under. I build small tools for the work I do every day and share them so anyone can use them. Signet tells you whether someone could send email pretending to be your domain, and what to change in your settings so they can't. You'll find more of my work at <a href="{BRAND_URL}">ry-ops.dev</a>.</p>
<p>Signet runs entirely in your web browser and keeps nothing you type. It's free for anyone to use under the MIT license.</p>
</div>
{col("Signet", tools)}
{col("Project", proj)}
{col("For machines", mach)}
</div>
<p class="legal"><a href="{BRAND_URL}">ry-ops.dev</a> · <a href="{REPO}">Source on GitHub</a> · Results describe what receivers should do under RFC 7208, 6376 and 7489; each mail provider makes its own final call.</p>
</div>
</footer>
</body>
</html>
"""

SCORE_SEC = '\n<section class="band" id="score" aria-labelledby="score-h">\n<div class="wrap">\n<span class="run"><b>004</b> / Score</span>\n<div class="split">\n<div>\n<h2 id="score-h">How is the score worked out, and how do I get to 100?</h2>\n</div>\n<div>\n<p class="lede">The score is 100 points split into fourteen small checks. Every report lists the ones you\'re missing, in a safe order, with the exact record to paste for each.</p>\n<p class="intro">The order matters. Tightening DMARC before your real senders pass SPF or DKIM sends your own mail to spam, so the policy steps always come last, after the reports have had time to show who sends as you.</p>\n</div>\n</div>\n<table class="tbl stack scoretbl">\n<caption>Where the 100 points come from</caption>\n<thead><tr><th scope="col">Area</th><th scope="col">Check</th><th scope="col" class="num">Points</th></tr></thead>\n<tbody>{rows}</tbody>\n</table>\n</div>\n</section>\n'

def landing():
    cards = [("spf", "SPF", "Who may send", "A list of the servers allowed to send mail for your domain. Receivers check the sending server against it."),
             ("dkim", "DKIM", "The seal", "A signature on every message, made with a key only your mail service holds. It proves the message wasn't changed."),
             ("dmarc", "DMARC", "The rule", "Tells receivers what to do when SPF and DKIM both fail for your From address, and sends you reports."),
             ("extras", "And the rest", "Delivery extras", "MX, MTA-STS, TLS-RPT and BIMI: where your mail goes, whether it's encrypted on the way, and your logo.")]
    cards_html = "".join(f'<li>{art.icon(k)}<h3>{t}</h3><p>{d}</p><span class="tag">{s}</span></li>' for i, (k, t, s, d) in enumerate(cards))
    pipe = "".join(f'<li{" class=gate" if g else ""}><h3>{n}</h3><p>{d}</p></li>' for n, d, g in PIPE)
    faq = "".join(f'<div id="faq-{i+1}"><h3>{esc(q)}</h3><p>{esc(a)}</p></div>' for i, (q, a) in enumerate(FAQ))
    steps = "".join(f'<li><div><h3>{esc(n)}</h3><p>{esc(t)}</p></div></li>' for n, t in HOWTO)
    rows = "".join(f'<tr><th scope="row">{a}</th><td>{esc(c)}</td><td class="num">{p}</td></tr>' for a, c, p in SCORE)
    score_sec = SCORE_SEC.replace("{rows}", rows)
    fn_tests, tests_html = tests_block(test_counts())
    return head() + header() + f"""
<main id="main">
<section class="hero" id="check" aria-labelledby="h1">
<div class="wrap">
<span class="run"><b>000</b> / SPF · DKIM · DMARC checker</span>
<div class="grid">
<div>
<h1 id="h1">Can someone send mail <em>as you</em>?{art.seal_h1()}</h1>
<p class="lede">Signet reads a domain's mail records, checks them against the rules receivers use, and tells you in plain words what to fix. It runs in your browser and keeps nothing.</p>
<ul class="cta">
<li><a class="btn" href="#what">What SPF, DKIM and DMARC do</a></li>
<li><a class="btn" href="{REPO}">{STAR}Star on GitHub<span class="n" data-stars="{SLUG}"></span></a></li>
</ul>
</div>
<form id="check-form" class="check" autocomplete="off" novalidate aria-label="Check a domain">
<div>
<label for="domain">Domain</label>
<input id="domain" name="domain" type="text" inputmode="url" placeholder="example.com" spellcheck="false" autocapitalize="off" required aria-describedby="domain-error">
<p id="domain-error" class="error" role="alert"></p>
</div>
<div class="row2">
<div>
<label for="selectors">DKIM selectors <span class="opt">(optional)</span></label>
<input id="selectors" name="selectors" type="text" placeholder="selector1, google" spellcheck="false" autocapitalize="off" aria-describedby="sel-hint">
</div>
<button type="submit">Check</button>
</div>
<p id="sel-hint" class="hint">The s= value from the DKIM-Signature header of a message you sent.</p>
<p class="try">Try one: <button type="button" data-try="gmail.com">gmail.com</button><button type="button" data-try="github.com">github.com</button><button type="button" data-try="example.com">example.com</button></p>
</form>
</div>
<figure class="drawing heroart">
{art.hero_wide()}
{art.hero_narrow()}
<figcaption>Mail from your own server passes all three checks. A forged letter with the same From line fails them and is refused, once your DMARC policy says reject.</figcaption>
<button class="motion" type="button" aria-pressed="false">Pause motion</button>
</figure>
<ul class="facts">
<li><b data-count="10">10</b><span>SPF lookups allowed, every one counted</span></li>
<li><b data-count="40">40</b><span>common DKIM selectors tried for you</span></li>
<li><b data-count="7">7</b><span>kinds of record checked</span></li>
<li><b>0</b><span>servers of mine that see your lookups</span></li>
</ul>
</div>
</section>

<section class="res-band" id="report" aria-label="Results" hidden>
<div class="wrap">
<span class="run">Your report</span>
<div id="results" tabindex="-1" aria-live="polite"></div>
</div>
</section>

<section class="band alt" id="what" aria-labelledby="what-h">
<div class="wrap">
<span class="run"><b>001</b> / The three records</span>
<h2 id="what-h">What do SPF, DKIM and DMARC each do?</h2>
<p class="lede">Each answers one question a receiving mail server asks before it trusts a message that says it's from you. You need all three for the answers to mean anything.</p>
<ul class="cards" data-reveal>{cards_html}</ul>
</div>
</section>

<section class="band" id="spf-limit" aria-labelledby="spf-h">
<div class="wrap">
<span class="run"><b>002</b> / SPF</span>
<div class="split">
<div>
<h2 id="spf-h">What is the SPF 10-lookup limit?</h2>
</div>
<div>
<p class="lede">An SPF check may make at most 10 DNS lookups, and the includes inside your providers' records count too. One over and receivers give up: SPF fails for every message, genuine ones included.</p>
<p class="intro">It creeps up quietly. Each new mail service you sign up for asks you to add an include, and each include can pull in more. Signet expands the whole tree and shows the count before a receiver finds it for you.</p>
</div>
</div>
<figure class="drawing">
{art.spf_wide()}
{art.spf_narrow()}
<figcaption>An example record with eleven lookups. The fix is to remove includes you no longer use, or replace one with the addresses it lists.</figcaption>
</figure>
</div>
</section>

<section class="band alt" id="dmarc" aria-labelledby="dmarc-h">
<div class="wrap">
<span class="run"><b>003</b> / DMARC</span>
<div class="split">
<div>
<h2 id="dmarc-h">Which DMARC policy should I use?</h2>
</div>
<div>
<p class="lede">Start with p=none and a report address, read the reports until your real senders all pass, then move to quarantine and finally reject.</p>
<p class="intro">Until the policy says quarantine or reject, a forged message that fails every check still gets delivered. Signet shows your current policy, whether subdomains get a weaker one, and whether the addresses collecting your reports are allowed to.</p>
</div>
</div>
<figure class="drawing">
{art.dmarc_wide()}
{art.dmarc_narrow()}
<figcaption>What each policy tells receivers to do with mail that fails both SPF and DKIM for your From address.</figcaption>
</figure>
</div>
</section>

{score_sec}
<section class="band alt" id="how" aria-labelledby="how-h">
<div class="wrap">
<span class="run"><b>005</b> / How it works</span>
<h2 id="how-h">How does Signet check a domain in your browser?</h2>
<p class="lede">Everything it needs is public DNS, which browsers can ask for directly. So the checks run on your device. The only files browsers can't fetch, your MTA-STS policy and BIMI logo, go through a small helper that stores nothing.</p>
<div class="pipebox"><ol class="pipe">{pipe}</ol><span class="packet" aria-hidden="true"></span></div>
<figure class="drawing fns">
{art.fns_wide(fn_tests)}
{art.fns_narrow(fn_tests)}
<figcaption>What runs when you press Check. Each box is a function in Signet's code, with the number of tests that call it.</figcaption>
</figure>
{tests_html}
<div class="caution"><p><b>What it can't check.</b> Whether your mail servers encrypt connections (STARTTLS): browsers can't open those connections, and neither can Cloudflare Workers, which block port 25. It also checks your published records, not how one particular message was signed.</p></div>
<h3 class="sub">How do I check my domain?</h3>
<ol class="steps">{steps}</ol>
</div>
</section>

<section class="band" id="faq" aria-labelledby="faq-h">
<div class="wrap">
<span class="run"><b>006</b> / Questions</span>
<h2 id="faq-h">Questions people ask</h2>
<div class="faq">{faq}</div>
</div>
</section>
</main>
<script type="module" src="js/app.js"></script>
""" + footer()

def page_404():
    return head("Page not found · Signet", "This page doesn't exist. Check a domain's SPF, DKIM and DMARC on Signet's home page.", SITE + "404.html", "noindex", graph=False).replace('href="favicon.svg"', 'href="/signet/favicon.svg"').replace('href="ry-ops.png"', 'href="/signet/ry-ops.png"').replace('href="styles.css"', 'href="/signet/styles.css"').replace('src="js/site.js"', 'src="/signet/js/site.js"').replace('href="fonts/', 'href="/signet/fonts/').replace('href="llms.txt"', 'href="/signet/llms.txt"') + header("/signet/") + f"""
<main id="main"><section class="hero"><div class="wrap">
<span class="run"><b>404</b> / Not found</span>
<h1>That page isn't here.</h1>
<p class="lede">Signet is one page. Head back to it to check a domain's SPF, DKIM and DMARC.</p>
<ul class="cta"><li><a class="btn on" href="/signet/">Go to Signet</a></li></ul>
</div></section></main>
""" + footer().replace('href="#', 'href="/signet/#').replace('href="llms', 'href="/signet/llms').replace('href="sitemap', 'href="/signet/sitemap')

if __name__ == "__main__":
    out = sys.argv[1]
    open(f"{out}/index.html", "w").write(landing())
    open(f"{out}/404.html", "w").write(page_404())
