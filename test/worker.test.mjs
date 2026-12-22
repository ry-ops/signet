import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { parseMtaStsPolicy, checkSvg, isValidDomain, dohTxt, mtaSts, bimi, rootHasXY, isFetchableLogoUrl, unescapeTxt } from '../worker/src/index.js';

const res = (status, body, headers = {}) => new Response(body, { status, headers });

test('parses an MTA-STS policy', () => {
  const p = parseMtaStsPolicy('version: STSv1\r\nmode: enforce\r\nmx: mx1.x.com\r\nmx: *.x.com\r\nmax_age: 604800\r\n');
  assert.deepEqual(p.errors, []); assert.equal(p.mode, 'enforce'); assert.equal(p.mx.length, 2);
  assert.equal(parseMtaStsPolicy('version: STSv2\nmode: on').errors.length, 4);
});

test('SVG checks', () => {
  const good = '<svg version="1.2" baseProfile="tiny-ps" viewBox="0 0 100 100" xmlns="http://www.w3.org/2000/svg"><title>X</title><rect/></svg>';
  assert.ok(checkSvg(good).every((c) => c.ok));
  assert.ok(checkSvg('<svg x="0" viewBox="0 0 10 20"><script/></svg>').some((c) => !c.ok));
  assert.ok(checkSvg('<svg y=\'0\' viewBox="0 0 10 20"></svg>').some((c) => !c.ok));
});

test('worker refuses bad input and unknown paths', async () => {
  assert.ok(!isValidDomain('10.0.0.1/x'));
  const call = (path, f = async () => { throw new Error('no network'); }) => worker.fetch(new Request(`https://w.test${path}`, { headers: { Origin: 'https://ry-ops.github.io' } }), { ALLOWED_ORIGINS: 'https://ry-ops.github.io' }, {}, f);
  assert.equal((await call('/mta-sts?domain=../etc')).status, 400);
  assert.equal((await call('/dns?name=x.com&type=ANY')).status, 400);
  assert.equal((await call('/nope')).status, 404);
  const ok = await call('/health');
  assert.equal(ok.headers.get('access-control-allow-origin'), 'https://ry-ops.github.io');
});

test('worker fetches only the URL it builds for MTA-STS and refuses redirects', async () => {
  const seen = [];
  const f = async (url) => { seen.push(url); return res(200, 'version: STSv1\nmode: testing\nmx: mx.x.com\nmax_age: 86400\n', { 'content-type': 'text/plain' }); };
  const r = await (await worker.fetch(new Request('https://w.test/mta-sts?domain=X.com'), {}, {}, f)).json();
  assert.deepEqual(seen, ['https://mta-sts.x.com/.well-known/mta-sts.txt']);
  assert.equal(r.ok, true); assert.equal(r.policy.mode, 'testing');
  const redir = async () => res(301, '', { location: 'https://evil.test/' });
  const r2 = await (await worker.fetch(new Request('https://w.test/mta-sts?domain=x.com'), {}, {}, redir)).json();
  assert.equal(r2.ok, false); assert.match(r2.error, /redirect/);
});

test('worker BIMI: looks up the record itself, checks the SVG', async () => {
  const svg = '<svg version="1.2" baseProfile="tiny-ps" viewBox="0 0 64 64"><title>Logo</title></svg>';
  const f = async (url) => url.startsWith('https://cloudflare-dns.com')
    ? res(200, JSON.stringify({ Status: 0, Answer: [{ type: 16, data: '"v=BIMI1; l=https://x.com/l.svg;"' }] }))
    : res(200, svg, { 'content-type': 'image/svg+xml' });
  const r = await (await worker.fetch(new Request('https://w.test/bimi?domain=x.com'), {}, {}, f)).json();
  assert.equal(r.logo, 'https://x.com/l.svg'); assert.equal(r.ok, true);
});

test('dohTxt joins quoted strings, keeps only TXT and fails on HTTP errors', async () => {
  const seen = [];
  const f = async (url) => { seen.push(url); return res(200, JSON.stringify({ Status: 0, Answer: [
    { type: 5, data: 'alias.x.com.' }, { type: 16, data: '"v=spf1 " "-all"' }, { type: 16, data: '"say \\"hi\\""' }, { type: 16, data: 'bare' }] })); };
  assert.deepEqual(await dohTxt('x.com', f), ['v=spf1 -all', 'say "hi"', 'bare']);
  assert.match(seen[0], /^https:\/\/cloudflare-dns\.com\/dns-query\?name=x\.com&type=TXT$/);
  await assert.rejects(dohTxt('x.com', async () => res(503, '')), /HTTP 503/);
});

test('mtaSts reports connection, status, size and content-type problems', async () => {
  const fail = await mtaSts('x.com', async () => { throw new TypeError('fetch failed'); });
  assert.equal(fail.ok, false); assert.match(fail.error, /Could not connect/);
  const slow = await mtaSts('x.com', async () => { const e = new Error('t'); e.name = 'AbortError'; throw e; });
  assert.equal(slow.error, 'Timed out.');
  assert.equal((await mtaSts('x.com', async () => res(404, ''))).error, 'HTTP 404.');
  const big = await mtaSts('x.com', async () => res(200, 'x'.repeat(65 * 1024)));
  assert.match(big.error, /64 KB/);
  const html = await mtaSts('x.com', async () => res(200, 'version: STSv1\nmode: enforce\nmx: mx.x.com\nmax_age: 86400\n', { 'content-type': 'text/html' }));
  assert.equal(html.ok, true); assert.match(html.warnings[0], /text\/plain/);
});

test('bimi refuses a missing record, a missing logo and http logos', async () => {
  const dns = (txt) => async () => res(200, JSON.stringify({ Status: 0, Answer: txt.map((data) => ({ type: 16, data })) }));
  assert.equal((await bimi('x.com', 'default', dns([]))).error, 'No BIMI record.');
  assert.match((await bimi('x.com', 'default', dns(['"v=BIMI1; a="']))).error, /No logo/);
  assert.match((await bimi('x.com', 'default', dns(['"v=BIMI1; l=http://x.com/l.svg"']))).error, /https/);
  assert.match((await bimi('x.com', 'default', dns(['"v=BIMI1; l=not a url"']))).error, /valid URL/);
});

test('rootHasXY finds x= or y= on the root <svg> only, quickly on hostile input', () => {
  assert.equal(rootHasXY('<svg x="0" viewBox="0 0 1 1"><title>t</title></svg>'), true);
  assert.equal(rootHasXY("<svg viewBox='0 0 1 1' y = '2'>"), true);
  assert.equal(rootHasXY('<svg viewBox="0 0 1 1" data-x="1" title="x = 1"><rect x="1"/></svg>'), false);
  assert.equal(rootHasXY('<svgfoo x="1">'), false);
  const hostile = '<svg ' + ' x'.repeat(16000);
  const t0 = Date.now();
  assert.equal(rootHasXY(hostile), false);
  assert.ok(checkSvg(hostile + '>').length > 0);
  assert.ok(Date.now() - t0 < 200, 'scan should be linear');
});

test('isFetchableLogoUrl allows https on a domain name only', () => {
  assert.ok(isFetchableLogoUrl('https://x.com/logo.svg'));
  for (const u of ['http://x.com/l.svg', 'https://127.0.0.1/l.svg', 'https://2130706433/l.svg', 'https://0x7f.1/l.svg', 'https://[::1]/l.svg',
    'https://x.com:8443/l.svg', 'https://u:p@x.com/l.svg', 'https://localhost/l.svg', 'https://box.internal/l.svg', 'not a url']) assert.ok(!isFetchableLogoUrl(u), u);
});

test('unescapeTxt decodes \\DDD bytes like the site does', () => {
  assert.equal(unescapeTxt('say \\"hi\\"\\059 ok'), 'say "hi"; ok');
});

test('bimi follows redirects only to fetchable URLs, and returns only SVG content', async () => {
  const dns = (logo) => [`https://cloudflare-dns.com/dns-query?name=default._bimi.x.com`, () => res(200, JSON.stringify({ Answer: [{ type: 16, data: `"v=BIMI1; l=${logo}"` }] }))];
  const svg = '<svg version="1.2" baseProfile="tiny-ps" viewBox="0 0 10 10"><title>X</title></svg>';
  const run = (routes) => {
    const seen = [];
    const f = async (url, init) => { seen.push([url, init?.redirect]); for (const [p, h] of routes) if (url.startsWith(p)) return h(); throw new Error('no route ' + url); };
    return bimi('x.com', 'default', f).then((r) => ({ r, seen }));
  };
  const hop = await run([dns('https://x.com/l.svg'), ['https://x.com/l.svg', () => res(302, '', { location: 'https://cdn.x.com/l.svg' })], ['https://cdn.x.com/l.svg', () => res(200, svg, { 'content-type': 'image/svg+xml' })]]);
  assert.equal(hop.r.ok, true);
  assert.ok(hop.seen.filter(([u]) => !u.includes('dns-query')).every(([, r]) => r === 'manual'));
  const toIp = await run([dns('https://x.com/l.svg'), ['https://x.com/l.svg', () => res(301, '', { location: 'https://169.254.169.254/latest' })]]);
  assert.equal(toIp.r.ok, false); assert.match(toIp.r.error, /redirects/); assert.equal(toIp.seen.length, 2);
  const html = await run([dns('https://x.com/l.svg'), ['https://x.com/l.svg', () => res(200, '<html></html>', { 'content-type': 'text/html' })]]);
  assert.match(html.r.error, /isn't an SVG/);
  const plain = await run([dns('https://x.com/l.svg'), ['https://x.com/l.svg', () => res(200, svg, { 'content-type': 'text/plain' })]]);
  assert.equal(plain.r.ok, false); assert.ok(plain.r.checks.some((c) => !c.ok && /text\/plain/.test(c.text)));
  const fake = await run([dns('https://x.com/l.svg'), ['https://x.com/l.svg', () => res(200, 'hello', { 'content-type': 'image/svg+xml' })]]);
  assert.match(fake.r.error, /isn't an SVG/); assert.equal(fake.r.svg, undefined);
  const ip = await run([dns('https://10.0.0.1/l.svg')]);
  assert.equal(ip.r.ok, false); assert.equal(ip.seen.length, 1);
});

test('worker responses carry nosniff, and input is trimmed before use', async () => {
  const seen = [];
  const f = async (url) => { seen.push(url); return res(200, JSON.stringify({ Status: 0 })); };
  const r = await worker.fetch(new Request('https://w.test/dns?name=%20X.com.%20&type=txt'), {}, {}, f);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.deepEqual(seen, ['https://cloudflare-dns.com/dns-query?name=x.com&type=TXT']);
});
