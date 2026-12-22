import test from 'node:test';
import assert from 'node:assert/strict';
import { checkMx, checkMtaStsDns, checkTlsRpt, checkBimiDns } from '../site/js/extras.js';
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

test('MX lookups that fail or find no domain', async () => {
  assert.equal((await checkMx('x.com', zoneResolver({ 'x.com|MX': 'ERROR' }))).grade, 'unknown');
  assert.equal((await checkMx('gone.com', zoneResolver({}, ['gone.com']))).grade, 'fail');
});

test('broken MTA-STS, TLS-RPT and BIMI records fail', async () => {
  const z = zoneResolver({
    '_mta-sts.two.com|TXT': ['v=STSv1; id=1', 'v=STSv1; id=2'],
    '_mta-sts.noid.com|TXT': ['v=STSv1;'],
    '_smtp._tls.norua.com|TXT': ['v=TLSRPTv1;'],
    'default._bimi.http.com|TXT': ['v=BIMI1; l=http://http.com/l.svg'],
    'default._bimi.nologo.com|TXT': ['v=BIMI1; a='],
  });
  assert.equal((await checkMtaStsDns('two.com', z)).grade, 'fail');
  const noid = await checkMtaStsDns('noid.com', z);
  assert.equal(noid.grade, 'fail'); assert.equal(noid.id, null);
  assert.equal((await checkTlsRpt('norua.com', z)).grade, 'fail');
  assert.equal((await checkTlsRpt('none.com', z)).grade, 'info');
  assert.equal((await checkBimiDns('http.com', z)).grade, 'fail');
  assert.equal((await checkBimiDns('nologo.com', z)).grade, 'warn');
  assert.equal((await checkBimiDns('none.com', z)).grade, 'info');
});

test('checkMx: a null MX must be alone and at preference 0; checkTlsRpt: one record only', async () => {
  const mixed = await checkMx('m.com', zoneResolver({ 'm.com|MX': ['0 .', '10 mx.m.com.'] }));
  assert.equal(mixed.grade, 'fail'); assert.equal(mixed.nullMx, false);
  const pref = await checkMx('p.com', zoneResolver({ 'p.com|MX': ['10 .'] }));
  assert.equal(pref.nullMx, true); assert.equal(pref.grade, 'warn');
  const two = await checkTlsRpt('t.com', zoneResolver({ '_smtp._tls.t.com|TXT': ['v=TLSRPTv1; rua=mailto:a@t.com', 'v=TLSRPTv1; rua=mailto:b@t.com'] }));
  assert.equal(two.grade, 'fail');
});
