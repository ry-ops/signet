import test from 'node:test';
import assert from 'node:assert/strict';
import { pickSpf, isIPv4, effectiveAll, parseSpf, checkSpf, isIPv6, LOOKUP_LIMIT } from '../site/js/spf.js';
import { zoneResolver } from './zone.mjs';

test('parseSpf reads qualifiers, mechanisms and modifiers', () => {
  const p = parseSpf('v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -include:_spf.x.com ~all redirect=y.com');
  assert.deepEqual(p.errors, []);
  assert.equal(p.terms[2].qualifier, '-'); assert.equal(p.terms[2].mechanism, 'include');
  assert.equal(p.terms[4].kind, 'modifier'); assert.equal(p.terms[4].name, 'redirect');
});

test('parseSpf flags bad terms', () => {
  const p = parseSpf('v=spf1 ip4:300.1.1.1 ip6:zz include: foo:bar redirect=a redirect=b');
  assert.equal(p.errors.length, 5);
  assert.ok(isIPv6('::1')); assert.ok(isIPv6('2001:db8::192.0.2.1')); assert.ok(!isIPv6('1:2:3'));
});

test('counts lookups through nested includes', async () => {
  const resolve = zoneResolver({
    'ex.com|TXT': ['v=spf1 include:a.com include:b.com mx a ~all', 'google-site-verification=x'],
    'a.com|TXT': ['v=spf1 include:c.com ip4:192.0.2.1 -all'],
    'b.com|TXT': ['v=spf1 ip6:2001:db8::/32 -all'],
    'c.com|TXT': ['v=spf1 exists:%{i}.x.c.com -all'],
    'ex.com|MX': ['10 mx.ex.com.'],
    'ex.com|A': ['192.0.2.9'],
  });
  const r = await checkSpf('ex.com', resolve);
  assert.equal(r.lookups, 6); // a.com, b.com, mx, a, c.com, exists
  assert.equal(r.voids, 0);
  assert.equal(r.all, '~');
  assert.equal(r.grade, 'pass');
  assert.deepEqual(r.ip4, ['192.0.2.1']);
});

test('over 10 lookups fails', async () => {
  const z = { 'big.com|TXT': ['v=spf1 ' + Array.from({ length: 11 }, (_, i) => `include:p${i}.com`).join(' ') + ' -all'] };
  for (let i = 0; i < 11; i++) z[`p${i}.com|TXT`] = ['v=spf1 -all'];
  const r = await checkSpf('big.com', zoneResolver(z));
  assert.equal(r.lookups, 11); assert.equal(r.grade, 'fail');
  assert.ok(r.findings.some((f) => /limit is 10/.test(f.text)));
});

test('no record, multiple records, +all, missing include, loops, redirect', async () => {
  assert.equal((await checkSpf('none.com', zoneResolver({}))).grade, 'fail');
  const multi = await checkSpf('m.com', zoneResolver({ 'm.com|TXT': ['v=spf1 -all', 'v=spf1 ~all'] }));
  assert.ok(multi.errors.some((e) => /2 SPF records/.test(e)));
  const plus = await checkSpf('p.com', zoneResolver({ 'p.com|TXT': ['v=spf1 +all'] }));
  assert.equal(plus.all, '+'); assert.equal(plus.grade, 'fail');
  const missing = await checkSpf('i.com', zoneResolver({ 'i.com|TXT': ['v=spf1 include:gone.com -all'] }, ['gone.com']));
  assert.ok(missing.errors.some((e) => /gone.com is used in an include but has no SPF/.test(e)));
  const loop = await checkSpf('l1.com', zoneResolver({ 'l1.com|TXT': ['v=spf1 include:l2.com -all'], 'l2.com|TXT': ['v=spf1 include:l1.com -all'] }));
  assert.ok(loop.errors.some((e) => /loop/.test(e)));
  const red = await checkSpf('r.com', zoneResolver({ 'r.com|TXT': ['v=spf1 redirect=_spf.r.com'], '_spf.r.com|TXT': ['v=spf1 ip4:192.0.2.0/24 -all'] }));
  assert.equal(red.lookups, 1); assert.equal(red.all, '-'); assert.equal(red.grade, 'pass');
});

test('void lookups and ptr warnings', async () => {
  const r = await checkSpf('v.com', zoneResolver({ 'v.com|TXT': ['v=spf1 a:x1.v.com a:x2.v.com mx:x3.v.com ptr ~all'] }));
  assert.equal(r.voids, 3);
  assert.ok(r.findings.some((f) => f.level === 'fail' && /void/.test(f.text)));
  assert.ok(r.warnings.some((w) => /ptr/.test(w)));
});

test('a failed DNS lookup is reported, not graded as missing', async () => {
  const r = await checkSpf('e.com', zoneResolver({ 'e.com|TXT': 'ERROR' }));
  assert.equal(r.grade, 'unknown');
});

test('pickSpf keeps only v=spf1 records', () => {
  assert.deepEqual(pickSpf(['v=spf1 -all', 'v=spf10 a', 'V=SPF1', 'spf1 -all', '  v=spf1 mx ~all']), ['v=spf1 -all', 'V=SPF1', '  v=spf1 mx ~all']);
});

test('isIPv4 accepts dotted quads only', () => {
  assert.ok(isIPv4('192.0.2.1')); assert.ok(isIPv4('0.0.0.0'));
  for (const bad of ['256.1.1.1', '1.2.3', '1.2.3.4.5', 'a.b.c.d', '1.2.3.-4', '']) assert.ok(!isIPv4(bad), bad);
});

test('effectiveAll follows redirect and reports a missing all', async () => {
  const z = (await import('./zone.mjs')).zoneResolver({
    'r.com|TXT': ['v=spf1 redirect=_spf.r.com'], '_spf.r.com|TXT': ['v=spf1 ip4:192.0.2.1 -all'],
    'd.com|TXT': ['v=spf1 mx ~all'], 'n.com|TXT': ['v=spf1 ip4:192.0.2.1'],
  });
  assert.equal(effectiveAll((await checkSpf('r.com', z)).root), '-');
  assert.equal(effectiveAll((await checkSpf('d.com', z)).root), '~');
  assert.equal(effectiveAll((await checkSpf('n.com', z)).root), null);
  assert.equal(effectiveAll(null), null);
});

test('checkSpf stops expanding past the lookup limit, so fan-out records stay cheap', async () => {
  // Every record includes five more, five levels deep: 3,905 includes if walked in full.
  const zone = {};
  const name = (path) => (path.length ? path.join('-') + '.fan.example' : 'fan.example');
  const fill = (path) => {
    if (path.length > 4) { zone[`${name(path)}|TXT`] = ['v=spf1 -all']; return; }
    const kids = [0, 1, 2, 3, 4].map((i) => [...path, i]);
    zone[`${name(path)}|TXT`] = [`v=spf1 ${kids.map((k) => 'include:' + name(k)).join(' ')} -all`];
    kids.forEach(fill);
  };
  fill([]);
  const resolve = zoneResolver(zone);
  const r = await checkSpf('fan.example', resolve);
  assert.ok(r.lookups > LOOKUP_LIMIT);
  assert.equal(r.stopped, true);
  assert.ok(resolve.calls.length <= LOOKUP_LIMIT + 1, `made ${resolve.calls.length} DNS queries`);
  assert.match(r.findings.find((f) => f.level === 'fail').text, /at least \d+ DNS lookups/);
});

test('checkSpf counts a failed MX lookup as a DNS failure, not a void lookup', async () => {
  const r = await checkSpf('x.com', zoneResolver({ 'x.com|TXT': ['v=spf1 mx -all'], 'x.com|MX': 'ERROR' }));
  assert.equal(r.voids, 0);
  assert.deepEqual(r.dnsFailures, ['x.com']);
  const none = await checkSpf('x.com', zoneResolver({ 'x.com|TXT': ['v=spf1 redirect=gone.example'] }));
  assert.ok(none.errors.some((e) => /used in a redirect/.test(e)));
});
