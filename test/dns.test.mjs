import test from 'node:test';
import assert from 'node:assert/strict';
import { countingResolver, txtData, cleanDomain, isValidDomain, makeResolver } from '../site/js/dns.js';

test('txtData joins quoted strings and handles escapes', () => {
  assert.equal(txtData('"v=spf1 include:a.com " "-all"'), 'v=spf1 include:a.com -all');
  assert.equal(txtData('"say \\"hi\\"\\059 ok"'), 'say "hi"; ok');
  assert.equal(txtData('v=DMARC1; p=none'), 'v=DMARC1; p=none');
});

test('cleanDomain strips what people paste', () => {
  assert.equal(cleanDomain(' https://Example.COM/path?x '), 'example.com');
  assert.equal(cleanDomain('someone@mail.example.org'), 'mail.example.org');
  assert.equal(cleanDomain('example.net.'), 'example.net');
  assert.ok(isValidDomain('a-b.example.co.uk'));
  assert.ok(!isValidDomain('localhost'));
  assert.ok(!isValidDomain('bad..example.com'));
  assert.ok(!isValidDomain('-x.com'));
});

function fakeFetch(handlers) {
  const seen = [];
  const f = async (url) => {
    seen.push(url);
    for (const [prefix, h] of handlers) if (url.startsWith(prefix)) return h(url);
    throw new TypeError('Failed to fetch');
  };
  f.seen = seen;
  return f;
}
const ok = (body) => ({ ok: true, status: 200, json: async () => body });

test('resolver uses Cloudflare, unquotes TXT, keeps AD flag', async () => {
  const f = fakeFetch([['https://cloudflare-dns.com', () => ok({ Status: 0, AD: true, Answer: [{ name: 'x.com.', type: 16, data: '"v=spf1 " "-all"' }] })]]);
  const r = await makeResolver({ fetchImpl: f })('x.com', 'TXT');
  assert.equal(r.status, 'NOERROR'); assert.equal(r.via, 'Cloudflare'); assert.equal(r.ad, true);
  assert.deepEqual(r.answers.map((a) => a.data), ['v=spf1 -all']);
});

test('resolver falls back to Google, then reports failure', async () => {
  const f = fakeFetch([['https://dns.google', () => ok({ Status: 3 })]]);
  const r = await makeResolver({ fetchImpl: f })('nope.example', 'TXT');
  assert.equal(r.status, 'NXDOMAIN'); assert.equal(r.via, 'Google');
  const g = fakeFetch([]);
  const r2 = await makeResolver({ fetchImpl: g })('x.com', 'TXT');
  assert.equal(r2.status, 'ERROR'); assert.match(r2.error, /Cloudflare.*Google/);
});

test('resolver tries the Worker last when one is set, and caches', async () => {
  const f = fakeFetch([['https://w.example.workers.dev/dns', () => ok({ Status: 0, Answer: [{ name: 'x.com', type: 15, data: '10 mx.x.com.' }] })]]);
  const resolve = makeResolver({ fetchImpl: f, workerUrl: 'https://w.example.workers.dev/' });
  const r = await resolve('x.com', 'MX');
  assert.equal(r.via, 'Worker'); assert.equal(r.answers[0].data, '10 mx.x.com.');
  await resolve('x.com', 'MX');
  assert.equal(f.seen.length, 3);
});

test('countingResolver records each query and passes the answer through', async () => {
  const inner = async (n, t) => ({ status: 'NOERROR', answers: [{ data: `${n}/${t}` }] });
  const r = countingResolver(inner);
  assert.equal((await r('a.com', 'TXT')).answers[0].data, 'a.com/TXT');
  await r('b.com', 'MX');
  assert.deepEqual(r.calls, ['a.com|TXT', 'b.com|MX']);
});

test('resolver treats REFUSED and other error codes as a failed lookup, not "no record"', async () => {
  const f = fakeFetch([
    ['https://cloudflare-dns.com', () => ok({ Status: 5 })],
    ['https://dns.google', () => ok({ Status: 0, Answer: [{ name: 'x.com.', type: 16, data: '"v=spf1 -all"' }] })],
  ]);
  const r = await makeResolver({ fetchImpl: f })('x.com', 'TXT');
  assert.equal(r.via, 'Google'); assert.equal(r.answers.length, 1);
  const all5 = fakeFetch([['https://', () => ok({ Status: 5 })]]);
  const bad = await makeResolver({ fetchImpl: all5 })('x.com', 'TXT');
  assert.equal(bad.status, 'ERROR'); assert.match(bad.error, /RCODE5/);
});
