import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { scoreReport, setDmarcTag, rewriteSpf, detectProvider, lookupCosts } from '../site/js/score.js';
import { checkSpf } from '../site/js/spf.js';
import { checkDmarc } from '../site/js/dmarc.js';
import { checkDkim } from '../site/js/dkim.js';
import { checkMx, checkMtaStsDns, checkTlsRpt } from '../site/js/extras.js';
import { zoneResolver } from './zone.mjs';

const key = (bits) => generateKeyPairSync('rsa', { modulusLength: bits }).publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const K2048 = key(2048);

async function run(zone, domain = 'x.com', nx = []) {
  const r = zoneResolver(zone, nx);
  const [spf, dmarc, dkim, mx, sts, tls] = await Promise.all([checkSpf(domain, r), checkDmarc(domain, r), checkDkim(domain, r), checkMx(domain, r), checkMtaStsDns(domain, r), checkTlsRpt(domain, r)]);
  return scoreReport({ domain, spf, dmarc, dkim, mx, sts, tls });
}

const PERFECT = {
  'x.com|TXT': ['v=spf1 include:_spf.google.com -all'],
  '_spf.google.com|TXT': ['v=spf1 ip4:192.0.2.0/24 ~all'],
  'x.com|MX': ['1 aspmx.l.google.com.'],
  'google._domainkey.x.com|TXT': [`v=DKIM1; k=rsa; p=${K2048}`],
  '_dmarc.x.com|TXT': ['v=DMARC1; p=reject; rua=mailto:d@x.com'],
  '_mta-sts.x.com|TXT': ['v=STSv1; id=1'],
  '_smtp._tls.x.com|TXT': ['v=TLSRPTv1; rua=mailto:t@x.com'],
};

test('points add up to 100 and a perfect domain scores 100 with no steps', async () => {
  const s = await run(PERFECT);
  assert.equal(s.max, 100);
  assert.equal(s.score, 100); assert.equal(s.letter, 'A');
  assert.deepEqual(s.steps, []);
});

test('94-style domain: missing TLS-RPT costs 5 and the step gives the record', async () => {
  const z = { ...PERFECT }; delete z['_smtp._tls.x.com|TXT'];
  const s = await run(z);
  assert.equal(s.score, 95);
  assert.equal(s.steps.length, 1);
  assert.equal(s.steps[0].id, 'tls-rpt'); assert.equal(s.steps[0].gain, 5);
  assert.deepEqual(s.steps[0].records[0], { host: '_smtp._tls.x.com', type: 'TXT', value: 'v=TLSRPTv1; rua=mailto:tls-reports@x.com', note: undefined });
});

test('empty domain: steps run in a safe order and their gains add up to 100', async () => {
  const s = await run({ 'x.com|MX': ['10 x-com.mail.protection.outlook.com.'] });
  assert.equal(s.score, 0);
  const ids = s.steps.map((x) => x.id);
  assert.deepEqual(ids, ['spf-record', 'dkim-key', 'dmarc-record', 'mta-sts', 'tls-rpt', 'dmarc-quarantine', 'dmarc-reject']);
  assert.equal(s.steps.reduce((n, x) => n + x.gain, 0), 100);
  assert.equal(s.steps[0].records[0].value, 'v=spf1 include:spf.protection.outlook.com ~all');
  assert.equal(s.steps[2].records[0].value, 'v=DMARC1; p=none; rua=mailto:dmarc-reports@x.com');
  assert.equal(s.steps.at(-2).records[0].value, 'v=DMARC1; p=quarantine; rua=mailto:dmarc-reports@x.com');
  assert.equal(s.steps.at(-1).risk, 'blocks');
  assert.match(s.steps.find((x) => x.id === 'mta-sts').records[1].value, /mode: testing\nmx: x-com\.mail\.protection\.outlook\.com\nmax_age: 604800/);
});

test('DMARC fixes rewrite the existing record and keep its other tags', async () => {
  const s = await run({ ...PERFECT, '_dmarc.x.com|TXT': ['v=DMARC1; p=none; pct=20; sp=none; rua=mailto:d@x.com; adkim=s'] });
  const by = Object.fromEntries(s.steps.map((x) => [x.id, x]));
  assert.equal(by['dmarc-pct'].records[0].value, 'v=DMARC1; p=none; sp=none; rua=mailto:d@x.com; adkim=s');
  // each step builds on the ones before it, so quarantine already has pct removed
  assert.equal(by['dmarc-quarantine'].records[0].value, 'v=DMARC1; p=quarantine; sp=none; rua=mailto:d@x.com; adkim=s');
  assert.equal(by['dmarc-reject'].records[0].value, 'v=DMARC1; p=reject; sp=none; rua=mailto:d@x.com; adkim=s');
  assert.equal(s.score, 100 - 5 - 10 - 5); // pct, quarantine, reject; sp=none equals p=none so not weaker
});

test('SPF fixes: +all, ptr and the lookup costs', async () => {
  const s = await run({ ...PERFECT, 'x.com|TXT': ['v=spf1 ptr include:_spf.google.com +all'] });
  const by = Object.fromEntries(s.steps.map((x) => [x.id, x]));
  assert.equal(by['spf-all'].records[0].value, 'v=spf1 ptr include:_spf.google.com -all');
  assert.equal(by['spf-clean'].records[0].value, 'v=spf1 include:_spf.google.com -all');
  const costs = lookupCosts((await checkSpf('x.com', zoneResolver({ 'x.com|TXT': ['v=spf1 include:a.com mx ~all'], 'a.com|TXT': ['v=spf1 include:b.com ~all'], 'b.com|TXT': ['v=spf1 -all'] }))).root);
  assert.deepEqual(costs, [{ term: 'include:a.com', lookups: 2 }, { term: 'mx', lookups: 1 }]);
});

test('a domain that never sends mail needs only SPF -all and DMARC reject', async () => {
  const s = await run({ 'n.com|MX': ['0 .'], 'n.com|TXT': ['v=spf1 -all'], '_dmarc.n.com|TXT': ['v=DMARC1; p=reject; rua=mailto:d@n.com'] }, 'n.com');
  assert.equal(s.score, 100);
});

test('a failed DNS lookup is listed as unchecked, not as a step', async () => {
  const s = await run({ ...PERFECT, 'x.com|TXT': 'ERROR' });
  assert.ok(s.unchecked.some((x) => x.id === 'spf-record'));
  assert.ok(!s.steps.some((x) => x.area === 'SPF'));
});

test('helpers', () => {
  assert.equal(setDmarcTag('v=DMARC1; p=none; rua=mailto:a@b.c', 'p', 'reject'), 'v=DMARC1; p=reject; rua=mailto:a@b.c');
  assert.equal(setDmarcTag('v=DMARC1; rua=mailto:a@b.c', 'p', 'none'), 'v=DMARC1; p=none; rua=mailto:a@b.c');
  assert.equal(setDmarcTag('v=DMARC1; p=none; pct=5', 'pct', null), 'v=DMARC1; p=none');
  assert.equal(rewriteSpf('v=spf1 a mx ?all'), 'v=spf1 a mx ~all');
  assert.equal(rewriteSpf('v=spf1 a', { all: '-all' }), 'v=spf1 a -all');
  assert.equal(detectProvider([{ host: 'alt1.aspmx.l.google.com' }]).include, '_spf.google.com');
  assert.equal(detectProvider([{ host: 'mx.example.net' }]), null);
});
