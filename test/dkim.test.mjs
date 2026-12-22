import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { parseDkim, assessKey, checkDkim, parseSelectors, rsaKeyBits } from '../site/js/dkim.js';
import { zoneResolver } from './zone.mjs';

const spki = (bits) => generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const pkcs1 = (bits) => generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ type: 'pkcs1', format: 'der' }).toString('base64');
const k2048 = spki(2048);

test('reads RSA key size from SPKI and bare RSAPublicKey', () => {
  assert.equal(rsaKeyBits(Buffer.from(k2048, 'base64')), 2048);
  assert.equal(rsaKeyBits(Buffer.from(spki(1024), 'base64')), 1024);
  assert.equal(rsaKeyBits(Buffer.from(pkcs1(2048), 'base64')), 2048);
  assert.equal(rsaKeyBits(Buffer.from([1, 2, 3])), null);
});

test('assessKey grades keys', () => {
  assert.equal(assessKey(`v=DKIM1; k=rsa; p=${k2048}`).grade, 'pass');
  assert.equal(assessKey(`v=DKIM1; k=rsa; p=${spki(1024)}`).grade, 'warn');
  assert.equal(assessKey('v=DKIM1; p=').revoked, true);
  assert.equal(assessKey('v=DKIM1; p=!!!').grade, 'fail');
  const ed = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64');
  assert.equal(assessKey(`v=DKIM1; k=ed25519; p=${ed}`).grade, 'pass');
  assert.equal(assessKey(`v=DKIM1; t=y; p=${k2048}`).testing, true);
});

test('parseSelectors cleans input', () => {
  assert.deepEqual(parseSelectors('selector1, s2._domainkey.x.com  google;bad sel!'), ['selector1', 's2', 'google', 'bad']);
});

test('finds typed and common selectors, reports missing typed ones', async () => {
  const resolve = zoneResolver({
    'selector1._domainkey.x.com|TXT': [`v=DKIM1; k=rsa; p=${k2048}`],
    'custom._domainkey.x.com|TXT': [`v=DKIM1; k=rsa; p=${k2048}`],
  });
  const r = await checkDkim('x.com', resolve, { selectors: ['custom', 'typo'] });
  assert.deepEqual(r.found.map((f) => f.selector), ['custom', 'selector1']);
  assert.deepEqual(r.missingTyped, ['typo']);
  assert.equal(r.grade, 'warn');
});

test('nothing found with no typed selector is unknown, NX hint shown', async () => {
  const r = await checkDkim('x.com', zoneResolver({}, ['_domainkey.x.com']));
  assert.equal(r.grade, 'unknown'); assert.equal(r.baseNx, true);
  assert.ok(r.findings.some((f) => /doesn't exist in DNS/.test(f.text)));
});

test('parseDkim reads tags, lowercases names and skips broken parts', () => {
  assert.deepEqual(parseDkim('v=DKIM1; K=rsa; p=abc=; junk; =x; t=y:s'), { v: 'DKIM1', k: 'rsa', p: 'abc=', t: 'y:s' });
  assert.deepEqual(parseDkim('p='), { p: '' });
  assert.deepEqual(parseDkim(''), {});
});

test('assessKey reports a key that only looks like base64 instead of throwing', async () => {
  for (const p of ['A', 'AAAAA', 'QUJD=X']) assert.equal(assessKey(`v=DKIM1; p=${p}`).grade, 'fail', p);
  const r = await checkDkim('x.com', zoneResolver({ 'default._domainkey.x.com|TXT': ['v=DKIM1; k=rsa; p=A'] }));
  assert.equal(r.found[0].grade, 'fail');
});
