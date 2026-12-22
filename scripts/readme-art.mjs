// Draws the animated SVGs in docs/anim/ for the README, from real runs of
// Signet's own code on fake zones (reserved example names only), so the
// pictures can't drift from what the code does. test/readme-art.test.mjs
// fails if a committed SVG no longer matches.
// Run: node scripts/readme-art.mjs   (writes docs/anim/*.svg)
import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { zoneResolver } from '../test/zone.mjs';
import { checkSpf, LOOKUP_LIMIT } from '../site/js/spf.js';
import { checkDkim, assessKey, COMMON_SELECTORS } from '../site/js/dkim.js';
import { checkDmarc } from '../site/js/dmarc.js';
import { checkMx, checkMtaStsDns, checkTlsRpt, checkBimiDns } from '../site/js/extras.js';
import { scoreReport, lookupCosts } from '../site/js/score.js';
import { mtaSts } from '../worker/src/index.js';
import { countTests, splitTests } from './testcounts.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '');
// A fixed 2048-bit public key (no private half exists anywhere), so output is repeatable.
const KEY = 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlO4BFLBirgqwRXqDxa0UgDD6eddswTtq3pkc9ydbkPzmb6GEoAbi0nXxl1riIAYbzRXxy8Ls24Szx4YkBcOJA1B//jTkz+vc7guFlLSxL4/ya5qqeV7Kfp9npx3wrSMS18w6T989cSjhLOVv/ML6g6HkVHwp6mKjzJjaLpjgwNkN1C/ets+ip4MxN2/tgLZ25746EwyBJDdiz7wGee/leC+MFstKsxihd1T0FFNIGo8pwwoQmT87D2vqLnPNZ7ZqFhH6fWhENE7OkuVqvziWKv9l/HwAxy4SAGY8xcC/fPGx916ptwF196jOJLCWaZIqjTNMIaE02o3rlO5h3FQS4wIDAQAB';
const M = { zoneResolver, checkSpf, LOOKUP_LIMIT, checkDkim, assessKey, COMMON_SELECTORS, checkDmarc, checkMx, checkMtaStsDns, checkTlsRpt, checkBimiDns, scoreReport, lookupCosts, mtaSts, countTests, splitTests, readFileSync, ROOT };
const W = 880;
const C = { bg: '#161514', panel: '#1f1e1b', line: '#3a3833', ink: '#f2f0e9', muted: '#a8a397', dim: '#6f6b63', red: '#e8644a', green: '#7dbb8e', amber: '#e2ad4b', blue: '#8fb3d9' };
const MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace";
const SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI',Helvetica,Arial,sans-serif";
const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const f = (x) => +x.toFixed(2);
const fit = (s, n) => (s.length > n ? s.slice(0, n - 1) + '…' : s);

class Timeline {
  constructor(loop) { this.loop = loop; this.kf = []; this.n = 0; }
  p(t) { return Math.max(0, Math.min(100, (t / this.loop) * 100)); }
  add(body) { const name = 'k' + this.n++; this.kf.push(`@keyframes ${name}{${body}}.${name}{animation:${name} ${this.loop}s linear infinite}`); return `a ${name}`; }
  show(t0, t1 = this.loop - 0.5, fade = 0.2) {
    const a = this.p(t0), b = Math.max(a, this.p(t0 + fade)), c = Math.max(b, this.p(t1)), d = Math.max(c, this.p(Math.min(t1 + fade, this.loop)));
    return this.add(`0%,${f(a)}%{opacity:0}${f(b)}%,${f(c)}%{opacity:1}${f(d)}%,100%{opacity:0}`);
  }
  move(t0, t1, dx, dy) {
    const a = this.p(t0), b = Math.max(a + 0.6, this.p(t1));
    return this.add(`0%,${f(a)}%{opacity:0;transform:translate(0px,0px)}${f(a + 0.3)}%{opacity:1}${f(b - 0.3)}%{opacity:1}${f(b)}%,100%{opacity:0;transform:translate(${dx}px,${dy}px)}`) + ' mid';
  }
  grow(t0, t1) {
    const a = this.p(t0), b = Math.max(a, this.p(t1)), e = this.p(this.loop - 0.5);
    return this.add(`0%,${f(a)}%{transform:scaleX(0)}${f(b)}%,${f(e)}%{transform:scaleX(1)}100%{transform:scaleX(0)}`) + ' gx';
  }
  dash(t0, t1, len) {
    const a = this.p(t0), b = Math.max(a, this.p(t1)), e = this.p(this.loop - 0.5);
    return this.add(`0%,${f(a)}%{stroke-dashoffset:${f(len)}}${f(b)}%,${f(e)}%{stroke-dashoffset:0}100%{stroke-dashoffset:${f(len)}}`);
  }
  css() { return this.kf.join('\n'); }
}

const T = (x, y, s, o = {}) => `<text x="${x}" y="${y}"${o.cls ? ` class="${o.cls}"` : ''}${o.size ? ` font-size="${o.size}"` : ''}${o.anchor ? ` text-anchor="${o.anchor}"` : ''}${o.weight ? ` font-weight="${o.weight}"` : ''}${o.fill ? ` fill="${o.fill}"` : ''}>${esc(s)}</text>`;
const G = (cls, inner) => `<g class="${cls}">${inner}</g>`;
const box = (x, y, w, h, o = {}) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="${o.rx ?? 8}" fill="${o.fill ?? C.panel}" stroke="${o.stroke ?? C.line}"${o.cls ? ` class="${o.cls}"` : ''}/>`;
const label = (x, y, s) => T(x, y, s.toUpperCase(), { cls: 'm dim', size: 11 });

function frame({ h, tl, title, tag, source, desc, body }) {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${h}" viewBox="0 0 ${W} ${h}" role="img" aria-labelledby="t d">
<title id="t">${esc(title)}</title>
<desc id="d">${esc(desc)}</desc>
<style>
text{font-family:${SANS};fill:${C.ink}}
.m{font-family:${MONO}}.mu{fill:${C.muted}}.dim{fill:${C.dim}}.g{fill:${C.green}}.r{fill:${C.red}}.am{fill:${C.amber}}
.gx{transform-box:fill-box;transform-origin:0 50%}
${tl.css()}
@media (prefers-reduced-motion:reduce){.a{animation:none!important}.mid{display:none}}
</style>
<rect width="${W}" height="${h}" rx="14" fill="${C.bg}"/>
<rect x="0.5" y="0.5" width="${W - 1}" height="${h - 1}" rx="13.5" fill="none" stroke="${C.line}"/>
<circle cx="24" cy="22" r="4.5" fill="${C.red}"/>
${T(38, 26, 'signet · behind the scenes · ' + tag, { cls: 'm mu', size: 12 })}
${T(W - 24, 26, source, { cls: 'm dim', size: 11, anchor: 'end' })}
<line x1="0" y1="42" x2="${W}" y2="42" stroke="${C.line}"/>
${T(24, 74, title, { size: 19, weight: 650 })}
${body}
</svg>
`;
}

// ---------- shared fake zone (all names under reserved example domains) ----------
const DKIM_REC = `v=DKIM1; k=rsa; p=${KEY}`;
const PERFECT = {
  'example.com|TXT': ['v=spf1 include:_spf.mailhost.example -all'],
  '_spf.mailhost.example|TXT': ['v=spf1 ip4:192.0.2.0/24 ~all'],
  'example.com|MX': ['10 mx1.example.com.'],
  'selector1._domainkey.example.com|TXT': [DKIM_REC],
  '_dmarc.example.com|TXT': ['v=DMARC1; p=reject; rua=mailto:dmarc@example.com'],
  '_mta-sts.example.com|TXT': ['v=STSv1; id=1'],
  '_smtp._tls.example.com|TXT': ['v=TLSRPTv1; rua=mailto:tls@example.com'],
  'default._bimi.example.com|TXT': ['v=BIMI1; l=https://example.com/logo.svg; a='],
};

async function overview(M) {
  const tl = new Timeline(11);
  const r = M.zoneResolver(PERFECT);
  const [spf, dmarc, dkim, mx, sts, tls, bimi] = await Promise.all([M.checkSpf('example.com', r), M.checkDmarc('example.com', r), M.checkDkim('example.com', r, { selectors: ['selector1'] }), M.checkMx('example.com', r), M.checkMtaStsDns('example.com', r), M.checkTlsRpt('example.com', r), M.checkBimiDns('example.com', r)]);
  const sc = M.scoreReport({ domain: 'example.com', spf, dkim, dmarc, mx, sts, tls });
  const calls = r.calls;
  const dkimCalls = calls.filter((c) => c.includes('._domainkey.'));
  const lines = []; let dk = false;
  for (const c of calls) {
    const [name, type] = c.split('|');
    if (name.includes('._domainkey.')) { if (!dk) { lines.push({ type, name: '<sel>._domainkey.example.com', note: `×${dkimCalls.length}` }); dk = true; } continue; }
    lines.push({ type, name, note: (PERFECT[c] ? '✓' : '—') });
  }
  const shown = lines.slice(0, 10);
  let b = '';
  b += label(24, 108, 'your browser');
  b += box(24, 118, 250, 40);
  b += `<clipPath id="typed"><rect x="36" y="124" width="200" height="30" class="${tl.grow(0.3, 1.3)}"/></clipPath>`;
  b += `<g clip-path="url(#typed)">${T(38, 144, 'example.com', { cls: 'm', size: 16 })}</g>`;
  b += `<rect x="24" y="168" width="104" height="34" rx="17" fill="${C.red}"/>` + T(76, 190, 'Check', { size: 14, weight: 650, anchor: 'middle' });
  b += `<rect x="20" y="164" width="112" height="42" rx="21" fill="none" stroke="${C.ink}" stroke-width="2" class="${tl.show(1.4, 1.9, 0.1)} mid"/>`;
  b += box(24, 222, 250, 132);
  b += T(38, 246, 'makeResolver()', { cls: 'm', size: 13, weight: 700 });
  const res = [['1', 'cloudflare-dns.com', 'first', C.green], ['2', 'dns.google', 'fallback', C.dim], ['3', 'signet-api.ry-ops.dev', 'last', C.dim]];
  res.forEach(([n, host, note, col], i) => {
    const y = 272 + i * 26;
    b += `<circle cx="44" cy="${y - 4}" r="4" fill="${col}"/>` + T(56, y, host, { cls: 'm', size: 12 }) + T(262, y, note, { cls: 'm dim', size: 10, anchor: 'end' });
  });
  b += `<circle cx="44" cy="268" r="9" fill="none" stroke="${C.green}" stroke-width="2" class="${tl.show(1.9, 4.6, 0.15)} mid"/>`;
  b += T(24, 382, 'DNS-over-HTTPS from your device · cached per run', { cls: 'mu', size: 12 });
  b += T(24, 402, 'no database · no accounts · no logs', { cls: 'dim', size: 12 });
  b += label(304, 108, `queries sent · ${calls.length} in all`);
  shown.forEach((l, i) => {
    const y = 132 + i * 25, t = 2 + i * 0.26;
    b += G(tl.show(t), T(304, y, l.type.padEnd(4), { cls: 'm am', size: 12 }) + T(344, y, fit(l.name, 34), { cls: 'm', size: 12 }) + T(600, y, l.note, { cls: l.note === '✓' ? 'm g' : 'm dim', size: 12, anchor: 'end' }));
  });
  b += G(tl.show(4.8), T(304, 402, `${dkimCalls.length} DKIM selector probes, 6 at a time`, { cls: 'm dim', size: 11 }));
  b += label(630, 108, 'checks');
  const chips = [['SPF', spf], ['DKIM', dkim], ['DMARC', dmarc], ['MX', mx], ['MTA-STS', sts], ['TLS-RPT', tls], ['BIMI', bimi]];
  chips.forEach(([n, res2], i) => {
    const y = 118 + i * 32, ok = res2.grade === 'pass';
    b += box(630, y, 112, 26, { rx: 13 }) + T(650, y + 18, n, { cls: 'm', size: 12, weight: 700 });
    b += `<circle cx="728" cy="${y + 13}" r="6" fill="${ok ? C.green : C.amber}" class="${tl.show(5 + i * 0.22)}"/>`;
  });
  const R = 46, L = 2 * Math.PI * R;
  b += `<circle cx="806" cy="200" r="${R}" fill="none" stroke="${C.line}" stroke-width="10"/>`;
  b += `<circle cx="806" cy="200" r="${R}" fill="none" stroke="${C.green}" stroke-width="10" stroke-linecap="round" stroke-dasharray="${f(L)}" transform="rotate(-90 806 200)" class="${tl.dash(6.8, 8.4, L)}"/>`;
  b += G(tl.show(8.4), T(806, 213, sc.letter, { size: 38, weight: 800, anchor: 'middle' }));
  b += G(tl.show(8.4), T(806, 272, `${sc.score} / ${sc.max}`, { cls: 'm', size: 14, weight: 700, anchor: 'middle' }));
  b += G(tl.show(8.8), T(630, 382, `scoreReport() · 14 checks`, { cls: 'm mu', size: 12 }) + T(630, 402, `${sc.steps.length} steps left`, { cls: 'm dim', size: 12 }));
  return frame({ h: 424, tl, tag: 'overview', source: 'drawn from a real run of site/js on a fake zone', title: 'What happens when you press Check',
    desc: `Typing example.com and pressing Check: makeResolver sends ${calls.length} DNS-over-HTTPS queries to Cloudflare (Google and the helper only as fallbacks), seven checks run, and scoreReport gives ${sc.score} out of ${sc.max}, grade ${sc.letter}.`, body: b });
}

const SPF_ZONE = {
  'example.com|TXT': ['v=spf1 include:_spf.mailhost.example include:spf.newsletter.example include:helpdesk.example mx -all'],
  '_spf.mailhost.example|TXT': ['v=spf1 include:_netblocks1.mailhost.example include:_netblocks2.mailhost.example include:_netblocks3.mailhost.example ~all'],
  '_netblocks1.mailhost.example|TXT': ['v=spf1 ip4:192.0.2.0/24 ~all'], '_netblocks2.mailhost.example|TXT': ['v=spf1 ip4:198.51.100.0/24 ~all'], '_netblocks3.mailhost.example|TXT': ['v=spf1 ip6:2001:db8::/32 ~all'],
  'spf.newsletter.example|TXT': ['v=spf1 include:a.newsletter.example include:b.newsletter.example ~all'],
  'a.newsletter.example|TXT': ['v=spf1 ip4:203.0.113.0/25 ~all'], 'b.newsletter.example|TXT': ['v=spf1 ip4:203.0.113.128/25 ~all'],
  'helpdesk.example|TXT': ['v=spf1 a mx ~all'], 'helpdesk.example|A': ['192.0.2.10'], 'helpdesk.example|MX': ['10 mx.helpdesk.example.'], 'mx.helpdesk.example|A': ['192.0.2.11'],
  'example.com|MX': ['10 mx1.example.com.'], 'mx1.example.com|A': ['192.0.2.25'],
};

async function spfScene(M) {
  const tl = new Timeline(13);
  const spf = await M.checkSpf('example.com', M.zoneResolver(SPF_ZONE));
  const costs = M.lookupCosts(spf.root);
  const rows = [{ depth: 0, text: 'example.com  v=spf1 …', counts: false }];
  const walk = (node, depth) => { for (const t of node.terms || []) { if (!t.counts) continue; rows.push({ depth, text: t.raw, counts: true }); if (t.child) walk(t.child, depth + 1); } };
  walk(spf.root, 1);
  let b = '', n = 0;
  b += label(24, 104, 'every include expanded · checkSpf()');
  const times = [];
  rows.forEach((row, i) => {
    const y = 128 + i * 24, t = 0.6 + i * 0.5, x = 30 + row.depth * 22;
    times.push(t);
    let inner = '';
    if (row.depth) inner += `<path d="M${x - 14} ${y - 18} V${y - 4} H${x - 4}" fill="none" stroke="${C.line}"/>`;
    inner += T(x, y, row.text, { cls: 'm', size: 12.5 });
    if (row.counts) { n++; inner += T(560, y, `+1  #${n}`, { cls: n > M.LOOKUP_LIMIT ? 'm r' : 'm am', size: 12, anchor: 'end' }); }
    b += G(tl.show(t), inner);
  });
  const total = spf.lookups;
  const lastT = times[times.length - 1];
  b += label(600, 104, 'dns lookups');
  let k = 0;
  rows.forEach((row, i) => { if (!row.counts) return; k++; const t = times[i], next = (rows.slice(i + 1).findIndex((r2) => r2.counts)); const tEnd = next < 0 ? 13 - 0.5 : times[i + 1 + next];
    b += G(tl.show(t, next < 0 ? undefined : tEnd - 0.05, 0.05) + (next < 0 ? '' : ' mid'), T(600, 170, String(k), { size: 56, weight: 800, cls: k > M.LOOKUP_LIMIT ? 'r' : '' }) + T(600 + (k > 9 ? 70 : 38), 170, `/ ${M.LOOKUP_LIMIT}`, { cls: 'mu', size: 20 })); });
  for (let c = 0; c < total; c++) {
    const x = 600 + c * 22, over = c >= M.LOOKUP_LIMIT;
    b += `<rect x="${x}" y="190" width="18" height="18" rx="3" fill="none" stroke="${over ? C.red : C.line}"/>`;
    const idx = rows.filter((r2) => r2.counts)[c]; const t = times[rows.indexOf(idx)];
    b += `<rect x="${x + 3}" y="193" width="12" height="12" rx="2" fill="${over ? C.red : C.amber}" class="${tl.show(t)}"/>`;
  }
  b += T(600 + M.LOOKUP_LIMIT * 22 - 2, 224, 'limit', { cls: 'm dim', size: 10, anchor: 'end' });
  b += label(600, 262, 'lookupCosts()');
  costs.forEach((c, i) => b += G(tl.show(lastT + 1 + i * 0.25), T(600, 286 + i * 22, fit(c.term, 30), { cls: 'm', size: 12 }) + T(856, 286 + i * 22, String(c.lookups), { cls: 'm am', size: 12, anchor: 'end' })));
  const by = 430;
  b += G(tl.show(lastT + 0.8), `<rect x="24" y="${by - 26}" width="${W - 48}" height="40" rx="8" fill="#3a1d17" stroke="${C.red}"/>` + T(40, by, `${total} > ${M.LOOKUP_LIMIT} lookups → permerror: receivers fail SPF for every message. Nobody tells you.`, { size: 14, weight: 650 }));
  return frame({ h: 466, tl, tag: 'spf', source: 'checkSpf() + lookupCosts() on a fake zone', title: 'SPF: every include expanded, every lookup counted',
    desc: `An SPF record whose includes add up to ${total} DNS lookups. Each include is expanded in turn and the counter passes the limit of ${M.LOOKUP_LIMIT}, which makes SPF fail for every message. lookupCosts shows which includes cost the most.`, body: b });
}

function derLines(b64) {
  const by = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  const hex = (a, z) => Array.from(by.slice(a, z), (x) => x.toString(16).padStart(2, '0')).join(' ');
  return [
    [hex(0, 4), 'SEQUENCE', 'SubjectPublicKeyInfo'],
    [hex(4, 6) + ' ' + hex(6, 8) + ' …', 'SEQUENCE', 'rsaEncryption 1.2.840.113549.1.1.1'],
    [hex(19, 24), 'BIT STRING', 'wraps the RSA key'],
    [hex(24, 28), 'SEQUENCE', 'RSAPublicKey'],
    [hex(28, 33) + ' ' + hex(33, 35) + ' …', 'INTEGER', 'modulus: 257 bytes, leading 00 dropped'],
    [hex(by.length - 5, by.length), 'INTEGER', 'exponent 65537'],
  ];
}

async function dkimScene(M) {
  const tl = new Timeline(12);
  const sel = M.COMMON_SELECTORS;
  const hit = 'selector1';
  const z = M.zoneResolver({ [`${hit}._domainkey.example.com|TXT`]: [DKIM_REC] });
  const dk = await M.checkDkim('example.com', z);
  const key = dk.found[0];
  const bits = M.assessKey(DKIM_REC).bits;
  let b = label(24, 104, `${sel.length} common selectors · 6 at a time · checkDkim()`);
  sel.forEach((s, i) => {
    const col = i % 4, row = Math.floor(i / 4), x = 24 + col * 104, y = 130 + row * 26, wave = Math.floor(i / 6), t = 0.5 + wave * 0.42;
    const ok = s === hit;
    b += T(x + 14, y, s, { cls: 'm mu', size: 12 });
    b += `<circle cx="${x + 4}" cy="${y - 4}" r="4" fill="${ok ? C.green : C.line}" class="${tl.show(t)}"/>`;
    if (ok) b += G(tl.show(t), T(x + 14, y, s, { cls: 'm g', size: 12, weight: 700 }));
  });
  const t0 = 0.5 + Math.ceil(sel.length / 6) * 0.42 + 0.3;
  b += G(tl.show(t0), label(460, 104, 'found') + T(460, 128, `${hit}._domainkey.example.com  TXT`, { cls: 'm g', size: 12 }) + T(460, 148, fit(`v=DKIM1; k=rsa; p=${KEY}`, 52), { cls: 'm dim', size: 11 }));
  b += G(tl.show(t0 + 0.5), label(460, 184, 'rsaKeyBits(): walk the DER'));
  derLines(KEY).forEach(([h, tag, note], i) => {
    const y = 208 + i * 24;
    b += G(tl.show(t0 + 0.9 + i * 0.5), T(460 + i * 8, y, h, { cls: 'm am', size: 11.5 }) + T(856, y, tag, { cls: 'm', size: 11.5, anchor: 'end', weight: 700 }));
  });
  const tEnd = t0 + 0.9 + 6 * 0.5 + 0.3;
  b += G(tl.show(tEnd), T(460, 382, `${bits} bits`, { size: 34, weight: 800, cls: 'g' }) + T(856, 366, '≥ 2048: strong · +10 points', { cls: 'mu', size: 13, anchor: 'end' }) + T(856, 386, 'under 1024 fails · under 2048 warns', { cls: 'dim', size: 12, anchor: 'end' }));
  b += T(24, 402, `DNS can't list selectors, so Signet guesses — and says "not found" may mean "not guessed".`, { cls: 'dim', size: 12 });
  return frame({ h: 424, tl, tag: 'dkim', source: 'checkDkim() + rsaKeyBits() on a fake zone', title: 'DKIM: find the key, then measure it',
    desc: `Signet probes ${sel.length} common DKIM selectors six at a time and finds ${hit}. It then walks the key's DER structure (SEQUENCE, BIT STRING, RSAPublicKey, INTEGER modulus) to count ${bits} bits, which is strong.`, body: b });
}

async function dmarcScene(M) {
  const tl = new Timeline(13);
  const z = M.zoneResolver({ '_dmarc.example.com|TXT': ['v=DMARC1; p=reject; rua=mailto:reports@dmarc-service.example'], 'example.com._report._dmarc.dmarc-service.example|TXT': ['v=DMARC1'] });
  const d = await M.checkDmarc('example.com', z);
  const perm = d.findings.find((x) => /permission/.test(x.text));
  let b = label(24, 104, 'a forged message: SPF fails, DKIM fails · what each policy does');
  b += box(470, 116, 130, 196) + T(535, 140, 'receiver', { cls: 'm', size: 12, anchor: 'middle', weight: 700 }) + T(535, 160, 'SPF ✗  DKIM ✗', { cls: 'm r', size: 11, anchor: 'middle' }) + T(535, 178, 'reads p=', { cls: 'm dim', size: 11, anchor: 'middle' });
  const rows = [['p=none', 'Inbox', 'delivered · you get a report', C.amber], ['p=quarantine', 'Spam', 'sent to the spam folder', C.amber], ['p=reject', 'Refused', 'never delivered', C.green]];
  rows.forEach(([pol, dest, note, col], i) => {
    const y = 150 + i * 62, t = 0.6 + i * 2.5;
    b += T(24, y + 5, pol, { cls: 'm', size: 14, weight: 700 });
    const env = `<rect x="150" y="${y - 12}" width="40" height="26" rx="3" fill="${C.ink}"/><path d="M150 ${y - 12} l20 14 l20 -14" fill="none" stroke="${C.bg}" stroke-width="2"/>`;
    b += `<g class="${tl.move(t, t + 1.0, 300, 0)}">${env}</g>`;
    if (i < 2) b += `<g class="${tl.move(t + 1.05, t + 1.6, 190, 0)}">${env}</g>`;
    else b += `<g class="${tl.move(t + 1.05, t + 1.7, -260, 0)}">${env}</g>`;
    b += G(tl.show(t + 1.6), T(660, y + 5, (i < 2 ? '→ ' : '✗ ') + dest, { size: 14, weight: 700, fill: col }) + T(660, y + 23, note, { cls: 'mu', size: 12 }));
  });
  const t2 = 8.4;
  b += `<line x1="24" y1="330" x2="${W - 24}" y2="330" stroke="${C.line}"/>`;
  b += G(tl.show(t2), label(24, 354, 'reports going to another domain need its permission') + T(24, 376, '_dmarc.example.com  v=DMARC1; p=reject; rua=mailto:reports@dmarc-service.example', { cls: 'm', size: 12 }));
  b += G(tl.show(t2 + 0.8), T(24, 398, 'TXT  example.com._report._dmarc.dmarc-service.example  →  v=DMARC1', { cls: 'm am', size: 12 }));
  b += G(tl.show(t2 + 1.6), T(24, 420, '✓ ' + perm.text, { cls: 'g', size: 13 }));
  return frame({ h: 440, tl, tag: 'dmarc', source: 'checkDmarc() on a fake zone', title: 'DMARC: what receivers do with mail that fails',
    desc: 'A forged message fails SPF and DKIM. With p=none it is delivered and reported, with p=quarantine it goes to spam, with p=reject it is refused. Then Signet checks that an outside report address has published permission at example.com._report._dmarc.dmarc-service.example.', body: b });
}

async function pathScene(M) {
  const tl = new Timeline(14);
  const z = M.zoneResolver({ 'example.com|MX': ['10 example-com.mail.protection.outlook.com.'] });
  const [spf, dmarc, dkim, mx, sts, tls] = await Promise.all([M.checkSpf('example.com', z), M.checkDmarc('example.com', z), M.checkDkim('example.com', z), M.checkMx('example.com', z), M.checkMtaStsDns('example.com', z), M.checkTlsRpt('example.com', z)]);
  const sc = M.scoreReport({ domain: 'example.com', spf, dkim, dmarc, mx, sts, tls });
  const EFF = { quick: 'one DNS record', 'some work': 'some setup', careful: 'take it slowly' };
  const RISK = { safe: ['safe', C.green], watch: ['check first', C.amber], blocks: ['can stop real mail', C.red] };
  const grade = (s) => (s >= 90 ? 'A' : s >= 75 ? 'B' : s >= 60 ? 'C' : s >= 40 ? 'D' : 'F');
  let b = label(24, 104, `example.com with Microsoft 365 MX and nothing else · score ${sc.score} · scoreReport().steps`);
  let total = sc.score; const marks = [[0.4, total]];
  sc.steps.forEach((s, i) => {
    const y = 132 + i * 40, t = 1 + i * 1.25;
    b += box(24, y - 20, 560, 32);
    b += T(40, y, String(i + 1), { cls: 'm dim', size: 13 }) + T(64, y, s.label, { size: 14 });
    b += T(356, y, EFF[s.effort], { cls: 'm dim', size: 11 });
    const [rk, col] = RISK[s.risk];
    b += T(574, y, rk, { cls: 'm', size: 10.5, anchor: 'end', fill: col });
    b += G(tl.show(t), `<rect x="24" y="${y - 20}" width="560" height="32" rx="8" fill="none" stroke="${col}"/>` + T(30, y, '', {}) + `<path d="M${W - 300 + 6} ${y - 5} l5 5 l9 -10" stroke="${C.green}" stroke-width="2.5" fill="none" transform="translate(-260 0)"/>`);
    b += G(tl.show(t), T(310, y, `+${s.gain}`, { cls: 'm g', size: 13, weight: 700, anchor: 'end' }));
    total += s.gain; marks.push([t, total]);
  });
  marks.forEach(([t, s], i) => {
    const last = i === marks.length - 1, tNext = last ? undefined : marks[i + 1][0] - 0.05;
    b += G(tl.show(t, tNext, 0.05) + (last ? '' : ' mid'), T(620, 190, String(s), { size: 64, weight: 800 }) + T(620, 220, `/ ${sc.max}`, { cls: 'mu', size: 16 }) + T(856, 190, grade(s), { size: 64, weight: 800, anchor: 'end', cls: s >= 90 ? 'g' : s >= 60 ? 'am' : 'r' }));
  });
  b += `<rect x="620" y="244" width="236" height="12" rx="6" fill="${C.line}"/>`;
  let acc = 0;
  sc.steps.forEach((s, i) => { const w = (236 * s.gain) / sc.max, x = 620 + (236 * acc) / sc.max; acc += s.gain; b += `<rect x="${f(x)}" y="244" width="${f(w)}" height="12" fill="${RISK[s.risk][1]}" class="${tl.grow(1 + i * 1.25, 1.3 + i * 1.25)}"/>`; });
  b += T(620, 290, 'Safe steps first.', { size: 14, weight: 650 }) + T(620, 310, 'DMARC enforcement last, after', { cls: 'mu', size: 13 }) + T(620, 328, 'your reports show real mail passing.', { cls: 'mu', size: 13 });
  b += T(620, 362, 'Each step comes with the exact', { cls: 'dim', size: 12 }) + T(620, 380, 'record, e.g. step 1:', { cls: 'dim', size: 12 });
  b += T(620, 400, fit(sc.steps[0].records[0].value, 36), { cls: 'm am', size: 11 });
  return frame({ h: 424, tl, tag: 'path to 100', source: 'scoreReport() on a fake zone', title: 'From 0 to 100, in an order that won\'t break your mail',
    desc: `A domain with only Microsoft 365 MX starts at ${sc.score}. scoreReport lists ${sc.steps.length} steps: ${sc.steps.map((s) => s.label + ' +' + s.gain).join(', ')}. Completing them in order raises the score to ${sc.max}; the DMARC policy steps that can stop real mail come last.`, body: b });
}

async function pipelineScene(M) {
  const tl = new Timeline(11);
  const tc = M.countTests(M.ROOT);
  const cnt = Object.fromEntries(tc.functions.map((x) => [x.fn, x.tests]));
  const checks = ['checkSpf', 'checkDkim', 'checkDmarc', 'checkMx', 'checkMtaStsDns', 'checkTlsRpt', 'checkBimiDns'];
  const dur = [2.2, 3.0, 1.4, 0.9, 1.0, 1.0, 1.1];
  let b = label(24, 104, 'site/js · plain ES modules · the same files run in node --test');
  const node = (x, y, w, name, cls) => box(x, y, w, 34, { cls }) + T(x + 12, y + 22, name, { cls: 'm', size: 12.5, weight: 700 }) + T(x + w - 10, y + 22, `${cnt[name] ?? 0} tests`, { cls: 'm dim', size: 11, anchor: 'end' });
  b += box(24, 216, 120, 34, { rx: 17 }) + T(84, 238, 'example.com', { cls: 'm', size: 12, anchor: 'middle' });
  b += node(170, 216, 200, 'makeResolver');
  b += `<path d="M144 233 H170 M370 233 H400" stroke="${C.line}" fill="none"/>`;
  checks.forEach((c, i) => {
    const y = 116 + i * 40;
    b += `<path d="M400 233 C410 233 410 ${y + 17} 420 ${y + 17}" stroke="${C.line}" fill="none"/>`;
    b += node(420, y, 226, c);
    b += `<rect x="421" y="${y + 30}" width="224" height="3" fill="${C.green}" class="${tl.grow(1.2, 1.2 + dur[i])}"/>`;
    b += `<path d="M646 ${y + 17} C660 ${y + 17} 660 233 674 233" stroke="${C.line}" fill="none"/>`;
  });
  b += T(420, 408, 'Promise.all: all seven run at once', { cls: 'dim', size: 12 });
  b += `<g class="${tl.show(4.3)}">${node(674, 196, 182, 'scoreReport')}</g>`;
  b += `<g class="${tl.show(4.8)}">${node(674, 240, 182, 'extrasGuide')}</g>`;
  b += G(tl.show(5.6), T(674, 306, 'report', { size: 16, weight: 700 }) + T(674, 326, 'grade · steps · records', { cls: 'mu', size: 12 }));
  b += G(tl.show(6.2), T(674, 370, `${tc.total} tests in all`, { cls: 'm g', size: 13, weight: 700 }) + T(674, 390, `${tc.functions.length} functions, all tested`, { cls: 'm mu', size: 12 }));
  b += `<circle cx="157" cy="233" r="5" fill="${C.green}" class="${tl.move(0.4, 1.1, 250, 0)}"/>`;
  return frame({ h: 424, tl, tag: 'under the hood', source: 'test counts from scripts/testcounts.mjs', title: 'The functions that run, and how many tests each has',
    desc: `example.com goes to makeResolver, then checkSpf, checkDkim, checkDmarc, checkMx, checkMtaStsDns, checkTlsRpt and checkBimiDns run at once, then scoreReport and extrasGuide build the report. Each box shows how many tests call it; ${tc.total} tests cover all ${tc.functions.length} exported functions.`, body: b });
}

async function helperScene(M) {
  const tl = new Timeline(12);
  const fake = (status, body, headers = {}) => async () => new Response(body, { status, headers });
  const ok = await M.mtaSts('example.com', fake(200, 'version: STSv1\nmode: enforce\nmx: mx1.example.com\nmax_age: 604800\n', { 'content-type': 'text/plain' }));
  const red = await M.mtaSts('example.com', fake(301, '', { location: 'https://www.example.com/' }));
  let b = '';
  const lane = (y, a, bx, txt) => box(24, y, 120, 34, { rx: 17 }) + T(84, y + 22, 'browser', { cls: 'm', size: 12, anchor: 'middle' });
  // 1 blocked
  b += label(24, 104, '1 · the page asks the site directly');
  b += lane(116) + box(596, 116, 260, 34) + T(608, 138, 'mta-sts.example.com/.well-known/…', { cls: 'm', size: 11.5 });
  b += `<line x1="420" y1="108" x2="420" y2="158" stroke="${C.red}" stroke-width="3"/>` + T(428, 112, 'CORS', { cls: 'm r', size: 11 });
  b += `<circle cx="150" cy="133" r="6" fill="${C.ink}" class="${tl.move(0.5, 1.5, 262, 0)}"/>`;
  b += G(tl.show(1.5), T(150, 174, '✗ blocked: the file has no Access-Control-Allow-Origin header', { cls: 'r', size: 12.5 }));
  // 2 via helper ok
  b += label(24, 210, '2 · the helper fetches it instead');
  b += lane(222) + box(300, 222, 230, 34) + T(312, 244, 'signet-api.ry-ops.dev', { cls: 'm', size: 12, weight: 700 }) + box(596, 222, 260, 34) + T(608, 244, "fetch(url, { redirect: 'manual' })", { cls: 'm', size: 11.5 });
  b += `<circle cx="150" cy="239" r="6" fill="${C.ink}" class="${tl.move(2.4, 3.0, 144, 0)}"/>`;
  b += `<circle cx="536" cy="239" r="6" fill="${C.ink}" class="${tl.move(3.1, 3.6, 54, 0)}"/>`;
  b += G(tl.show(3.8), T(300, 276, `${ok.status} text/plain → mode ${ok.policy.mode} · mx ${ok.policy.mx.join(', ')} · max_age ${ok.policy.maxAge}`, { cls: 'm g', size: 11.5 }));
  b += `<circle cx="590" cy="239" r="6" fill="${C.green}" class="${tl.move(4.2, 5.0, -434, 0)}"/>`;
  b += G(tl.show(5.0), T(24, 296, '✓ the parsed policy goes back to the page', { cls: 'g', size: 12.5 }));
  // 3 redirect refused
  b += label(24, 332, '3 · a policy URL that redirects');
  b += lane(344) + box(300, 344, 230, 34) + T(312, 366, 'signet-api.ry-ops.dev', { cls: 'm', size: 12, weight: 700 }) + box(596, 344, 260, 34) + T(608, 366, `answers ${red.status} → www.example.com`, { cls: 'm am', size: 11.5 });
  b += `<circle cx="150" cy="361" r="6" fill="${C.ink}" class="${tl.move(6.2, 6.8, 144, 0)}"/>`;
  b += `<circle cx="536" cy="361" r="6" fill="${C.ink}" class="${tl.move(6.9, 7.4, 54, 0)}"/>`;
  b += G(tl.show(7.8), T(300, 400, '✗ ' + red.error, { cls: 'r', size: 12.5 }));
  b += G(tl.show(8.8), T(24, 436, 'Stores nothing · logs off · only fetches URLs it builds from a checked domain · 64 KB / 32 KB caps', { cls: 'dim', size: 12 }));
  return frame({ h: 454, tl, tag: 'helper worker', source: 'worker/src/index.js mtaSts() with a fake fetch', title: 'The helper Worker: files a browser isn\'t allowed to read',
    desc: `A browser cannot read mta-sts.example.com because the file sends no CORS header. The helper Worker at signet-api.ry-ops.dev fetches it with redirects off and returns the parsed policy (mode ${ok.policy.mode}). When the policy URL redirects, it refuses: ${red.error}`, body: b });
}

async function testsScene(M) {
  const tl = new Timeline(12);
  const tc = M.countTests(M.ROOT);
  const files = tc.files.map((fl) => ({ file: fl.file, tests: fl.tests, names: M.splitTests(M.readFileSync(`${M.ROOT}/test/${fl.file}`, 'utf8')).blocks.map((x) => x.name) }));
  let b = T(24, 108, '$ npm test', { cls: 'm g', size: 14, weight: 700 }) + T(130, 108, '# node --test, no dependencies, runs offline against a fake DNS zone', { cls: 'm dim', size: 12 });
  const step = 7 / tc.total; let k = 0; const seq = [];
  files.forEach((fl, i) => {
    const y = 140 + i * 28;
    b += T(24, y, fl.file, { cls: 'm', size: 12.5 }) + T(856, y, String(fl.tests), { cls: 'm mu', size: 12.5, anchor: 'end' });
    fl.names.forEach((nm, j) => { const t = 0.8 + k * step; seq.push([t, nm]); b += `<rect x="${200 + j * 16}" y="${y - 11}" width="12" height="12" rx="2" fill="${C.line}"/><rect x="${200 + j * 16}" y="${y - 11}" width="12" height="12" rx="2" fill="${C.green}" class="${tl.show(t, undefined, 0.05)}"/>`; k++; });
  });
  const yT = 140 + files.length * 28 + 12;
  seq.forEach(([t, nm], i) => { const tn = i + 1 < seq.length ? seq[i + 1][0] : t + 0.5; b += G(tl.show(t, tn - 0.01, 0.01) + ' mid', T(24, yT, '✔ ' + fit(nm, 92), { cls: 'm g', size: 12 })); });
  const tEnd = 0.8 + tc.total * step + 0.4;
  b += G(tl.show(tEnd), T(24, yT, `ℹ tests ${tc.total}   ℹ pass ${tc.total}   ℹ fail 0`, { cls: 'm g', size: 13, weight: 700 }));
  b += G(tl.show(tEnd + 0.5), T(24, yT + 26, `Guards: the page's test counts must match, and all ${tc.functions.length} exported functions need a test.`, { cls: 'mu', size: 12.5 }));
  return frame({ h: yT + 52, tl, tag: 'tests', source: 'test names and counts from test/*.test.mjs', title: `${tc.total} tests, every exported function covered`,
    desc: `npm test runs ${tc.total} tests in ${files.length} files: ${files.map((fl) => fl.file + ' ' + fl.tests).join(', ')}. All pass, and guard tests fail if the page's counts go stale or a function has no test.`, body: b });
}

async function renderAll(M) {
  return { 'overview.svg': await overview(M), 'spf.svg': await spfScene(M), 'dkim.svg': await dkimScene(M), 'dmarc.svg': await dmarcScene(M), 'path-to-100.svg': await pathScene(M), 'under-the-hood.svg': await pipelineScene(M), 'helper.svg': await helperScene(M), 'tests.svg': await testsScene(M) };
}

export async function render() { return renderAll(M); }

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const out = await render();
  mkdirSync(`${ROOT}/docs/anim`, { recursive: true });
  for (const [name, svg] of Object.entries(out)) writeFileSync(`${ROOT}/docs/anim/${name}`, svg);
  console.log('wrote', Object.keys(out).map((n) => 'docs/anim/' + n).join(' '));
}
