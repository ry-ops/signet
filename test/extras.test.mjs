import test from 'node:test';
import assert from 'node:assert/strict';
import { checkMx, checkMtaStsDns, checkTlsRpt, checkBimiDns, overall } from '../site/js/extras.js';
import { zoneResolver } from './zone.mjs';

test('MX, null MX and missing MX', async () => {
  const r = await checkMx('x.com', zoneResolver({ 'x.com|MX': ['20 b.x.com.', '10 a.x.com.'] }));
  assert.deepEqual(r.hosts.map((h) => h.host), ['a.x.com', 'b.x.com']);
  assert.equal((await checkMx('n.com', zoneResolver({ 'n.com|MX': ['0 .'] }))).nullMx, true);
  assert.equal((await checkMx('z.com', zoneResolver({}))).grade, 'warn');
});

test('MTA-STS, TLS-RPT and BIMI records', async () => {
  const z = zoneResolver({
    '_mta-sts.x.com|TXT': ['v=STSv1; id=20261221'],
    '_smtp._tls.x.com|TXT': ['v=TLSRPTv1; rua=mailto:tls@x.com'],
    'default._bimi.x.com|TXT': ['v=BIMI1; l=https://x.com/logo.svg; a='],
  });
  assert.equal((await checkMtaStsDns('x.com', z)).id, '20261221');
  assert.equal((await checkTlsRpt('x.com', z)).grade, 'pass');
  const b = await checkBimiDns('x.com', z);
  assert.equal(b.logo, 'https://x.com/logo.svg'); assert.equal(b.vmc, null);
  assert.equal((await checkMtaStsDns('y.com', z)).grade, 'info');
});

test('overall grade', () => {
  assert.equal(overall({ spf: { grade: 'pass' }, dkim: { grade: 'pass' }, dmarc: { record: 'x', policy: 'reject', grade: 'pass' } }).letter, 'A');
  assert.equal(overall({ spf: { grade: 'pass' }, dkim: { grade: 'pass' }, dmarc: { record: 'x', policy: 'none', grade: 'warn' } }).letter, 'B');
  assert.equal(overall({ spf: { grade: 'fail' }, dkim: { grade: 'unknown' }, dmarc: { grade: 'fail' } }).letter, 'F');
});
