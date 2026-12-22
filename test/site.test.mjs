// Checks the page itself: the playbook's brand, footer, structured data and build rules.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, rmSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { COMMON_SELECTORS } from '../site/js/dkim.js';

const page = readFileSync('site/index.html', 'utf8');
const css = readFileSync('site/styles.css', 'utf8');
const text = (html) => html.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<[^>]+>/g, ' ').replace(/&#x27;|&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&').replace(/\s+/g, ' ');

test('one h1, skip link, labelled drawings', () => {
  assert.equal((page.match(/<h1[\s>]/g) || []).length, 1);
  assert.match(page, /class="skip" href="#main"/);
  for (const svg of page.match(/<svg class="art[^>]*>/g)) assert.match(svg, /role="img" aria-labelledby="[^"]+"/);
});

test('JSON-LD parses, joins up, and its FAQ and steps are visible on the page', () => {
  const blob = page.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)[1].replace(/<\\\//g, '</');
  const graph = JSON.parse(blob)['@graph'];
  const types = graph.map((n) => n['@type']);
  for (const t of ['Organization', 'WebSite', 'WebPage', 'BreadcrumbList', 'SoftwareApplication', 'SoftwareSourceCode', 'FAQPage', 'HowTo']) assert.ok(types.includes(t), t);
  const ids = new Set(graph.map((n) => n['@id']));
  const refs = JSON.stringify(graph).match(/"@id":"[^"]+"/g).map((s) => s.slice(7, -1));
  for (const r of refs) assert.ok(ids.has(r), `dangling @id ${r}`);
  const visible = text(page);
  for (const q of graph.find((n) => n['@type'] === 'FAQPage').mainEntity) {
    assert.ok(visible.includes(q.name), `FAQ question not on page: ${q.name}`);
    assert.ok(visible.includes(q.acceptedAnswer.text), `FAQ answer not on page: ${q.name}`);
  }
  for (const s of graph.find((n) => n['@type'] === 'HowTo').step) assert.ok(visible.includes(s.text), `HowTo step not on page: ${s.name}`);
});

test('numbers on the page match the code', () => {
  assert.match(page, new RegExp(`data-count="${COMMON_SELECTORS.length}"`));
  assert.ok(text(page).includes(`tries ${COMMON_SELECTORS.length} names`));
});

test('footer names Ryan, links ry-ops.dev and stays in plain words', () => {
  const foot = page.slice(page.indexOf('<footer>'));
  const about = text(foot.match(/<div class="me">([\s\S]*?)<\/div>/)[1]);
  assert.match(about, /^ ?ry-ops Hi, I'm Ryan, and ry-ops is the name I make things under\./);
  assert.match(foot, /href="https:\/\/ry-ops\.dev"/);
  for (const w of ['push to main', 'drift', 'repository', 'README', 'registry', 'fork', 'in the open']) assert.ok(!about.toLowerCase().includes(w.toLowerCase()), `footer uses "${w}"`);
  assert.ok(!/\b(we|our)\b/i.test(about), 'ry-ops copy is first person singular');
});

test('stars, share links and the motion control are present', () => {
  assert.ok((page.match(/data-stars="ry-ops\/signet"/g) || []).length >= 3);
  for (const s of ['x.com/intent', 'linkedin.com/sharing', 'bsky.app/intent', 'news.ycombinator.com', 'reddit.com/submit', 'copylink', 'class="native"']) assert.ok(page.includes(s), s);
  assert.match(page, /class="motion"/);
});

test('every drawing has a still frame and reduced motion turns motion off', () => {
  assert.match(css, /@media \(prefers-reduced-motion:reduce\)\{\s*html\{scroll-behavior:auto\}\s*\*,\*::before,\*::after\{animation:none!important/);
  for (const cls of ['m-real', 'm-fake', 'm-realv', 'm-fakev', 'needle-g', 'needle-gn']) assert.match(css, new RegExp(`\\.art \\.${cls}[,{][^}]*transform:`), `${cls} has no still position`);
});

test('in-page links point at ids that exist', () => {
  const ids = new Set([...page.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
  for (const [, id] of page.matchAll(/href="#([^"]+)"/g)) assert.ok(ids.has(id), `#${id} missing`);
});

test('build inlines the stylesheet', () => {
  rmSync('/tmp/signet-build-test', { recursive: true, force: true });
  execFileSync('node', ['scripts/build.mjs', '/tmp/signet-build-test']);
  const built = readFileSync('/tmp/signet-build-test/index.html', 'utf8');
  assert.ok(built.includes('<style>') && !built.includes('data-inline'));
  assert.ok(readFileSync('/tmp/signet-build-test/404.html', 'utf8').includes('url(/signet/fonts/'));
  for (const f of ['.nojekyll', 'robots.txt', 'sitemap.xml', 'llms.txt', 'llms-full.txt', 'og.png', 'favicon.svg', 'ry-ops.png']) assert.ok(existsSync(`/tmp/signet-build-test/${f}`), f);
});

test('the score table on the page matches the scoring code', async () => {
  const { scoreReport, LABELS } = await import('../site/js/score.js');
  const sc = scoreReport({ domain: 'x.com', spf: {}, dkim: {}, dmarc: {}, mx: { hosts: [] } });
  const rows = [...page.matchAll(/<tr><th scope="row">(\w+)<\/th><td>([^<]+)<\/td><td class="num">(\d+)<\/td><\/tr>/g)]
    .map(([, a, c, p]) => [a, c.replace(/&#x27;/g, "'"), +p]);
  assert.deepEqual(rows, sc.items.map((i) => [i.area, LABELS[i.id], i.max]));
  assert.equal(rows.reduce((n, r) => n + r[2], 0), 100);
});

test('section numbers run in order with no gaps', () => {
  const nums = [...page.matchAll(/<span class="run"><b>(\d{3})<\/b>/g)].map((m) => +m[1]);
  assert.deepEqual(nums, nums.map((_, i) => i));
});

test('test counts on the page match the tests, and every exported function has one', async () => {
  const { countTests } = await import('../scripts/testcounts.mjs');
  const tc = countTests();
  assert.ok(page.includes(`data-tests="${tc.total}">${tc.total} tests</b>`), `page says a different test total than ${tc.total}: run python3 scripts/page.py site`);
  const rows = [...page.matchAll(/<tr><th scope="row"><code>(\w+)<\/code><\/th><td>([^<]+)<\/td><td class="num">(\d+)<\/td><\/tr>/g)].map(([, fn, m, n]) => [fn, m, +n]);
  assert.deepEqual(rows, tc.functions.map((f) => [f.fn, f.module, f.tests]));
  const untested = tc.functions.filter((f) => f.tests === 0).map((f) => `${f.module} ${f.fn}`);
  assert.deepEqual(untested, [], `functions with no test: ${untested.join(', ')}`);
  for (const fn of ['makeResolver', 'checkSpf', 'checkDkim', 'checkDmarc', 'checkMx', 'checkMtaStsDns', 'checkTlsRpt', 'checkBimiDns', 'scoreReport', 'extrasGuide']) {
    const n = tc.functions.find((f) => f.fn === fn && f.module.startsWith('site/')).tests;
    const label = `${n} test${n === 1 ? '' : 's'}`;
    assert.ok(page.includes(`font-weight="600">${fn}</text><text class="tcount"`), `${fn} not in drawing`);
    assert.equal((page.match(new RegExp(`>${fn}</text><text class="tcount"[^>]*>${label}<`, 'g')) || []).length, 2, `${fn} count in drawing`);
  }
});

test('the function drawing has a still frame: lit by default, motion only when allowed', () => {
  assert.doesNotMatch(css.split('@media (prefers-reduced-motion:no-preference)')[0], /\.fnode\{[^}]*opacity:\s*0/);
  assert.match(css, /\.art \.fnode\{animation:fnode/);
});

test('workflows: GitHub-owned actions pinned to a full SHA, read-only by default, no injection-prone patterns', () => {
  const dir = '.github/workflows';
  for (const f of execFileSync('ls', [dir], { encoding: 'utf8' }).split('\n').filter((n) => n.endsWith('.yml'))) {
    const wf = readFileSync(`${dir}/${f}`, 'utf8');
    for (const [, ref] of wf.matchAll(/uses:\s*([^\s#]+)/g)) assert.match(ref, /^(actions|github)\/[\w.\/-]+@[0-9a-f]{40}$/, `${f}: ${ref}`);
    assert.match(wf, /^permissions:\n {2}contents: read$/m, `${f}: top-level permissions must be contents: read`);
    assert.doesNotMatch(wf, /pull_request_target|workflow_run/, f);
    for (const line of wf.split('\n').filter((l) => /\$\{\{\s*github\.event\./.test(l))) assert.doesNotMatch(line, /run:/, `${f}: untrusted event data in a run step`);
  }
});

test('the page has a Content Security Policy whose script hash matches its inline script', async () => {
  const { createHash } = await import('node:crypto');
  for (const p of ['site/index.html', 'site/404.html']) {
    const html = readFileSync(p, 'utf8');
    const csp = (html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/) || [])[1];
    assert.ok(csp, p);
    assert.match(csp, /default-src 'none'/); assert.match(csp, /base-uri 'none'/); assert.doesNotMatch(csp, /script-src[^;]*'unsafe-(inline|eval)'/);
    const inline = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
    assert.equal(inline.length, 1, p);
    const hash = createHash('sha256').update(inline[0]).digest('base64');
    assert.ok(csp.includes(`'sha256-${hash}'`), `${p}: inline script hash not in CSP`);
  }
});

test('the How it works wires stay visible: at least 3:1 against the background in both themes', () => {
  const rule = (css.match(/\.art \.fwire\{([^}]*)\}/) || [])[1] || '';
  const v = (rule.match(/stroke:var\(--([\w-]+)\)/) || [])[1];
  assert.ok(v, 'fwire stroke must be a colour variable');
  const pair = (name) => css.match(new RegExp(`--${name}:light-dark\\((#[0-9a-f]{6}),(#[0-9a-f]{6})\\)`, 'i')).slice(1);
  const lum = (hex) => { const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4)); return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]; };
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  const [fl, fd] = pair(v); const [bl, bd] = pair('bg');
  assert.ok(ratio(fl, bl) >= 3, `light: ${ratio(fl, bl).toFixed(2)}:1`);
  assert.ok(ratio(fd, bd) >= 3, `dark: ${ratio(fd, bd).toFixed(2)}:1`);
  assert.match(rule, /stroke-width:(1\.[5-9]|[2-9])/);
});
