import test from 'node:test';
import assert from 'node:assert/strict';
import { pickDmarc, parseDmarc, checkDmarc, orgDomain } from '../site/js/dmarc.js';
import { zoneResolver } from './zone.mjs';

test('orgDomain heuristic', () => {
  assert.equal(orgDomain('mail.example.com'), 'example.com');
  assert.equal(orgDomain('a.b.example.co.uk'), 'example.co.uk');
  assert.equal(orgDomain('example.com'), 'example.com');
});

test('parseDmarc reads tags and report addresses', () => {
  const p = parseDmarc('v=DMARC1; p=reject; rua=mailto:a@x.com,mailto:b@y.com!10m; adkim=s; pct=100');
  assert.deepEqual(p.errors, []);
  assert.equal(p.tags.p, 'reject'); assert.equal(p.rua.length, 2); assert.equal(p.rua[1].size, '10m');
});

test('parseDmarc catches bad values', () => {
  const p = parseDmarc('v=DMARC1; p=block; pct=150; adkim=x; rua=https://x.com; fo=2');
  assert.equal(p.errors.length, 5);
});

test('no record fails with a starter fix', async () => {
  const r = await checkDmarc('x.com', zoneResolver({}));
  assert.equal(r.grade, 'fail'); assert.match(r.findings[0].fix, /p=none/);
});

test('reject with own rua passes', async () => {
  const r = await checkDmarc('x.com', zoneResolver({ '_dmarc.x.com|TXT': ['v=DMARC1; p=reject; rua=mailto:d@x.com'] }));
  assert.equal(r.grade, 'pass'); assert.equal(r.policy, 'reject');
});

test('p=none warns; subdomain inherits org record with sp', async () => {
  const r = await checkDmarc('x.com', zoneResolver({ '_dmarc.x.com|TXT': ['v=DMARC1; p=none; rua=mailto:d@x.com'] }));
  assert.equal(r.grade, 'warn');
  const s = await checkDmarc('news.x.com', zoneResolver({ '_dmarc.x.com|TXT': ['v=DMARC1; p=reject; sp=quarantine; rua=mailto:d@x.com'] }));
  assert.equal(s.inherited, true); assert.equal(s.policy, 'quarantine');
});

test('external report address needs permission record', async () => {
  const base = { '_dmarc.x.com|TXT': ['v=DMARC1; p=reject; rua=mailto:r@vendor.net'] };
  const no = await checkDmarc('x.com', zoneResolver(base));
  assert.equal(no.external[0].authorised, false); assert.equal(no.grade, 'fail');
  const yes = await checkDmarc('x.com', zoneResolver({ ...base, 'x.com._report._dmarc.vendor.net|TXT': ['v=DMARC1'] }));
  assert.equal(yes.external[0].authorised, true); assert.equal(yes.grade, 'pass');
  // A provider's wildcard answers the exact name through DNS; Signet never asks for a literal "*".
  const resolve = zoneResolver({ ...base, '*._report._dmarc.vendor.net|TXT': ['v=DMARC1;'] });
  assert.equal((await checkDmarc('x.com', resolve)).external[0].authorised, false);
  assert.ok(!resolve.calls.some((c) => c.startsWith('*')));
});

test('two records fail; weaker sp warns', async () => {
  const two = await checkDmarc('x.com', zoneResolver({ '_dmarc.x.com|TXT': ['v=DMARC1; p=none', 'v=DMARC1; p=reject'] }));
  assert.equal(two.grade, 'fail');
  const sp = await checkDmarc('x.com', zoneResolver({ '_dmarc.x.com|TXT': ['v=DMARC1; p=reject; sp=none; rua=mailto:d@x.com'] }));
  assert.ok(sp.findings.some((f) => /weaker policy/.test(f.text)));
});

test('pickDmarc keeps only DMARC1 records', () => {
  assert.deepEqual(pickDmarc(['v=DMARC1; p=none', 'v=spf1 -all', ' V = DMARC1 ;p=reject', 'v=DMARC10; p=none', 'v=DMARC1']),
    ['v=DMARC1; p=none', ' V = DMARC1 ;p=reject', 'v=DMARC1']);
  assert.deepEqual(pickDmarc([]), []);
});

test('checkDmarc asks for report permission in the name of the domain that published the record', async () => {
  const zone = { '_dmarc.x.com|TXT': ['v=DMARC1; p=reject; rua=mailto:r@vendor.net'], 'x.com._report._dmarc.vendor.net|TXT': ['v=DMARC1'] };
  const sub = await checkDmarc('mail.x.com', zoneResolver(zone));
  assert.equal(sub.inherited, true);
  assert.equal(sub.external[0].record, 'x.com._report._dmarc.vendor.net');
  assert.equal(sub.external[0].authorised, true);
});

test('checkDmarc checks at most 10 report domains', async () => {
  const rua = Array.from({ length: 14 }, (_, i) => `mailto:r@v${i}.example`).join(',');
  const resolve = zoneResolver({ '_dmarc.x.com|TXT': [`v=DMARC1; p=none; rua=${rua}`] });
  const r = await checkDmarc('x.com', resolve);
  assert.equal(r.external.length, 10);
  assert.ok(r.findings.some((f) => /14 other domains/.test(f.text)));
  assert.equal(resolve.calls.filter((c) => c.includes('._report._dmarc.')).length, 10);
});
