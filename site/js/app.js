// Signet's checker: reads the form, runs the checks against public DNS, and draws the report.
import { CONFIG } from './config.js';
import { makeResolver, cleanDomain, isValidDomain } from './dns.js';
import { checkSpf, LOOKUP_LIMIT } from './spf.js';
import { checkDmarc } from './dmarc.js';
import { checkDkim, parseSelectors, COMMON_SELECTORS } from './dkim.js';
import { checkMx, checkMtaStsDns, checkTlsRpt, checkBimiDns } from './extras.js';
import { scoreReport, extrasGuide } from './score.js';

const $ = (sel, root = document) => root.querySelector(sel);
const SVGNS = 'http://www.w3.org/2000/svg';

// Build DOM safely: every piece of DNS data goes in as text, never as HTML.
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}
function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  for (const kid of kids) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}

const LABEL = { pass: 'Pass', warn: 'Needs work', fail: 'Fail', unknown: 'Unknown', info: 'Optional' };
const badge = (grade) => h('span', { class: `badge ${grade}` }, LABEL[grade] || grade);

function findingList(findings) {
  if (!findings?.length) return null;
  return h('ul', { class: 'findings' }, findings.map((f) => h('li', {},
    h('span', { class: `dot ${f.level}`, 'aria-hidden': 'true' }),
    h('div', {}, h('p', {}, h('span', { class: 'sr' }, `${LABEL[f.level] || f.level}: `), f.text),
      f.fix ? h('p', { class: 'fix' }, h('b', {}, 'Fix: '), f.fix) : null))));
}

function recordBox(label, text) {
  if (!text) return null;
  const copy = h('button', { class: 'copy', type: 'button' }, 'Copy');
  copy.addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(text); copy.textContent = 'Copied'; setTimeout(() => (copy.textContent = 'Copy'), 1500); } catch { /* clipboard blocked */ }
  });
  return h('div', { class: 'record' }, h('div', { class: 'rh' }, h('span', {}, label), copy), h('code', {}, text));
}

function rcard(id, title, grade, what, ...body) {
  return h('section', { class: 'rcard', id, 'aria-labelledby': `${id}-h` },
    h('header', {}, h('h3', { id: `${id}-h` }, title), grade ? badge(grade) : null), what ? h('p', { class: 'what' }, what) : null, ...body);
}

function spfTree(node) {
  if (!node) return null;
  const status = { none: 'no SPF record', error: 'error', dnsfail: 'lookup failed' }[node.status];
  return h('div', { class: 'tree' },
    h('div', { class: 'th' }, h('b', {}, node.domain), node.via ? h('span', { class: 'via' }, `via ${node.via}`) : null, status ? h('span', { class: 'bad' }, status) : null),
    ...(node.notes || []).map((n) => h('p', { class: 'note' }, n)),
    node.terms?.length ? h('ul', {}, node.terms.map((t) => h('li', {},
      h('code', { class: t.counts ? 'counts' : '' }, t.raw),
      t.counts ? h('span', { class: 'lk', title: 'Counts toward the 10-lookup limit' }, '1 lookup') : null,
      t.note ? h('span', { class: 'note' }, ` ${t.note}`) : null,
      t.child ? spfTree(t.child) : null))) : null);
}

function meter(n) {
  const cls = n > LOOKUP_LIMIT ? 'meter over' : n >= 8 ? 'meter near' : 'meter';
  return h('div', { class: cls, role: 'img', 'aria-label': `${n} of ${LOOKUP_LIMIT} DNS lookups used` },
    Array.from({ length: LOOKUP_LIMIT }, (_, i) => h('i', { class: i < n ? 'on' : '' })),
    h('span', {}, `${n} / ${LOOKUP_LIMIT} lookups`));
}

function renderSpf(r) {
  return rcard('r-spf', 'SPF', r.grade, 'Which servers may send mail for this domain.',
    r.root?.record ? meter(r.lookups) : null,
    h('div', { class: 'rgrid' },
      h('div', {}, findingList(r.findings)),
      h('div', {}, recordBox(`TXT at ${r.domain}`, r.root?.record),
        r.root?.record ? h('details', { class: 'more' }, h('summary', {}, 'Every include, expanded'), spfTree(r.root)) : null)));
}

const TAG_HELP = {
  v: 'Version. Always DMARC1.', p: 'Policy for this domain: none, quarantine or reject.', sp: 'Policy for subdomains.', np: 'Policy for subdomains that don\'t exist (newer DMARCbis tag).',
  pct: 'Share of failing mail the policy applies to.', rua: 'Where daily summary reports go.', ruf: 'Where per-message failure reports go (few receivers send them).',
  adkim: 'DKIM alignment: r relaxed, s strict.', aspf: 'SPF alignment: r relaxed, s strict.', fo: 'When to send failure reports.', rf: 'Failure report format.', ri: 'Seconds between summary reports.', t: 'Testing flag (DMARCbis).', psd: 'Public suffix domain flag (DMARCbis).',
};

function renderDmarc(r) {
  const rows = r.tags ? Object.entries(r.tags).map(([k, v]) => h('tr', {}, h('th', { scope: 'row' }, k), h('td', {}, v), h('td', {}, TAG_HELP[k] || ''))) : [];
  return rcard('r-dmarc', 'DMARC', r.grade, 'What receivers should do with mail that fails SPF and DKIM, and where reports go.',
    h('div', { class: 'rgrid' },
      h('div', {}, findingList(r.findings)),
      h('div', {}, recordBox(`TXT at ${r.queried}`, r.record),
        rows.length ? h('details', { class: 'more' }, h('summary', {}, 'Every tag, explained'), h('table', { class: 'tags' }, h('tbody', {}, rows))) : null)));
}

function renderDkim(r, typed) {
  const keys = r.found.map((k) => h('div', { class: 'key' },
    h('div', { class: 'kh' }, h('code', {}, `${k.selector}._domainkey`), badge(k.grade),
      h('span', { class: 'km' }, k.revoked ? 'revoked' : `${k.keyType.toUpperCase()}${k.bits ? ` · ${k.bits} bit` : ''}${k.cname ? ` · via ${k.cname}` : ''}`)),
    findingList(k.findings.filter((f) => f.level !== 'pass')), recordBox(`TXT at ${k.name}`, k.record)));
  const what = typed.length
    ? `Checked the ${typed.length} selector${typed.length === 1 ? '' : 's'} you entered and ${COMMON_SELECTORS.length} common ones.`
    : `Checked ${COMMON_SELECTORS.length} common selectors. Enter yours above for a sure answer.`;
  return rcard('r-dkim', 'DKIM', r.grade, what, findingList(r.findings), ...keys);
}

// "How to add it" under one delivery extra. Points only for the parts the score counts.
function extraGuide(g) {
  if (!g) return null;
  return h('div', { class: 'guide' },
    h('h5', {}, 'How to add it', g.points ? h('span', { class: 'gain' }, `+${g.points} points`) : h('span', { class: 'nopts' }, 'Not scored')),
    h('p', {}, g.why),
    ...(g.blockers || []).map((b) => h('p', { class: 'note watch' }, h('b', {}, 'First: '), b)),
    g.steps?.length ? h('ol', { class: 'how' }, g.steps.map((x) => h('li', {}, x))) : null,
    ...(g.records || []).map(pathRecord),
    g.riskNote ? h('p', { class: 'note safe' }, g.riskNote) : null);
}

function renderExtras(mx, sts, tls, bimi, domain, sc, dmarc) {
  const guide = extrasGuide({ domain, mx, bimi, dmarc, items: sc.items });
  const stsBox = h('div');
  const bimiBox = h('div');
  const list = mx.hosts.length && !mx.nullMx ? h('ol', { class: 'mx' }, mx.hosts.map((m) => h('li', {}, m.host, h('span', {}, ` · priority ${m.pref}`)))) : null;
  const el = rcard('r-more', 'Delivery extras', 'info', 'Where your mail is delivered, whether it travels encrypted, and your logo. MTA-STS and TLS-RPT count for 5 points each; MX and BIMI don\'t change the score.',
    h('div', { class: 'xgrid' },
      h('div', {}, h('h4', {}, 'MX ', badge(mx.grade)), findingList(mx.findings), list,
        h('p', { class: 'small' }, mx.dnssec ? 'DNSSEC: the resolver checked these answers\' signatures.' : 'DNSSEC: not checked (unsigned, or the resolver didn\'t say).'), extraGuide(guide.mx)),
      h('div', {}, h('h4', {}, 'TLS-RPT ', badge(tls.grade)), findingList(tls.findings), recordBox(`TXT at _smtp._tls.${domain}`, tls.record), extraGuide(guide.tls)),
      h('div', {}, h('h4', {}, 'MTA-STS ', badge(sts.grade)), findingList(sts.findings), recordBox(`TXT at _mta-sts.${domain}`, sts.record), stsBox, extraGuide(guide.sts)),
      h('div', {}, h('h4', {}, 'BIMI ', badge(bimi.grade)), findingList(bimi.findings), recordBox(`TXT at default._bimi.${domain}`, bimi.record), bimiBox, extraGuide(guide.bimi))));
  if (sts.record) workerCheck(`/mta-sts?domain=${encodeURIComponent(domain)}`, stsBox, (j) => j.ok
    ? [h('p', { class: 'ok' }, `Policy file found: mode ${j.policy.mode}, ${j.policy.mx.length} mx line${j.policy.mx.length === 1 ? '' : 's'}, max_age ${j.policy.maxAge}s.`), ...(j.warnings || []).map((w) => h('p', { class: 'amber' }, w)), recordBox(j.url, j.text)]
    : [h('p', { class: 'bad' }, `Policy file problem: ${j.error || (j.policy?.errors || []).join(' ')}`)]);
  if (bimi.record && bimi.logo) workerCheck(`/bimi?domain=${encodeURIComponent(domain)}`, bimiBox, (j) => [
    j.svg ? h('img', { class: 'bimi', alt: 'BIMI logo', src: 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(j.svg), width: 64, height: 64 }) : null,
    j.error ? h('p', { class: 'bad' }, j.error) : null,
    j.checks ? h('ul', { class: 'checks' }, j.checks.map((c) => h('li', { class: c.ok ? 'ok' : 'bad' }, `${c.ok ? '✓' : '✗'} ${c.text}`))) : null]);
  return el;
}

async function workerCheck(path, box, render) {
  if (!CONFIG.workerUrl) {
    box.append(h('p', { class: 'small' }, 'Reading this file needs the optional helper: browsers won\'t read files from another site.'));
    return;
  }
  box.append(h('p', { class: 'small' }, 'Checking…'));
  try {
    const res = await fetch(CONFIG.workerUrl.replace(/\/$/, '') + path);
    const j = await res.json();
    box.replaceChildren(...render(j).filter(Boolean));
  } catch { box.replaceChildren(h('p', { class: 'amber' }, 'The helper didn\'t answer, so this part was skipped.')); }
}

function gradeRing(letter, score) {
  const C = 2 * Math.PI * 48;
  const arc = s('circle', { class: 'arc', cx: 56, cy: 56, r: 48, 'stroke-dasharray': C.toFixed(1), 'stroke-dashoffset': C.toFixed(1) });
  const svg = s('svg', { viewBox: '0 0 112 112', 'aria-hidden': 'true' }, s('circle', { class: 'ring', cx: 56, cy: 56, r: 48 }), arc, s('text', { x: 56, y: 58 }, letter));
  requestAnimationFrame(() => requestAnimationFrame(() => arc.setAttribute('stroke-dashoffset', (C * (1 - score / 100)).toFixed(1))));
  return h('div', { class: `grade g${letter}`, role: 'img', 'aria-label': `Grade ${letter}, ${score} out of 100` }, svg, h('small', {}, `${score} / 100`));
}

function renderSummary(domain, spf, dkim, dmarc, sc) {
  const line = sc.score === 100 ? 'Full marks. Forging mail from this domain is as hard as DNS can make it.'
    : sc.letter === 'A' ? 'Strong. Forging mail from this domain is hard.'
    : sc.letter === 'B' ? 'Good, with a few things to tighten.'
    : sc.letter === 'C' ? 'Partly protected. Forged mail can still get through in places.'
    : 'Weak. Forged mail from this domain would likely be delivered.';
  return h('div', { class: 'summary' }, gradeRing(sc.letter, sc.score),
    h('div', {}, h('h2', {}, domain), h('p', {}, line),
      h('ul', { class: 'pills' }, [['SPF', spf.grade, '#r-spf'], ['DKIM', dkim.grade, '#r-dkim'], ['DMARC', dmarc.grade, '#r-dmarc']]
        .map(([n, gr, href]) => h('li', {}, h('a', { href, class: `pill ${gr}` }, h('i', { 'aria-hidden': 'true' }), `${n}: ${LABEL[gr]}`))),
        sc.steps.length ? h('li', {}, h('a', { href: '#r-path', class: 'pill up' }, `How to reach 100 (+${100 - sc.score})`)) : null)));
}

const EFFORT = { quick: 'One DNS record', 'some work': 'Some setup', careful: 'Take it slowly' };
const RISK = { safe: null, watch: 'Check first', blocks: 'Can stop real mail' };

function pathRecord(r) {
  const label = r.type === 'FILE' ? `File at ${r.host}` : `${r.type} record · name ${r.host}`;
  return h('div', {}, recordBox(label, r.value), r.note ? h('p', { class: 'small' }, r.note) : null);
}

function renderPath(sc) {
  const table = h('details', { class: 'more' }, h('summary', {}, 'How the 100 points add up'),
    h('table', { class: 'tags points' }, h('tbody', {}, sc.items.map((i) => h('tr', { class: i.done ? 'got' : '' },
      h('th', { scope: 'row' }, i.area), h('td', {}, i.label), h('td', {}, `${i.done ? i.max : 0} / ${i.max}`))))));
  if (!sc.steps.length) {
    return rcard('r-path', 'How do I get to 100?', sc.score === 100 ? 'pass' : 'info',
      sc.score === 100 ? 'You\'re there. Keep it there:' : 'Nothing Signet can suggest right now.',
      sc.score === 100 ? h('ul', { class: 'keep' },
        h('li', {}, 'When you add a new service that sends mail as you, add it to SPF and turn on its DKIM before its first send.'),
        h('li', {}, 'Read your DMARC reports now and then; a new sender failing shows up there first.'),
        h('li', {}, 'Rotate DKIM keys once a year or so.')) : null,
      sc.unchecked.length ? h('p', { class: 'small' }, `Couldn't check: ${sc.unchecked.map((i) => i.label).join(', ')}.`) : null,
      table);
  }
  const steps = h('ol', { class: 'path' }, sc.steps.map((st) => h('li', { class: `risk-${st.risk}` },
    h('span', { class: 'gain', 'aria-label': `${st.gain} points` }, `+${st.gain}`),
    h('div', {},
      h('h4', {}, st.title),
      h('p', { class: 'meta' }, h('span', {}, st.area), h('span', {}, EFFORT[st.effort] || st.effort), RISK[st.risk] ? h('span', { class: `rk ${st.risk}` }, RISK[st.risk]) : null),
      h('p', {}, st.why),
      st.riskNote ? h('p', { class: `note ${st.risk}` }, st.riskNote) : null,
      ...(st.records || []).map(pathRecord),
      st.steps?.length ? h('ul', { class: 'how' }, st.steps.map((x) => h('li', {}, x))) : null))));
  return rcard('r-path', 'How do I get to 100?', null,
    `${sc.steps.length} step${sc.steps.length === 1 ? '' : 's'} take${sc.steps.length === 1 ? 's' : ''} this domain from ${sc.score} to 100. Do them in this order: the last ones change what happens to real mail, so they come after everything that makes your real mail pass.`,
    steps,
    sc.unchecked.length ? h('p', { class: 'small' }, `Couldn't check, so not counted: ${sc.unchecked.map((i) => i.label).join(', ')}.`) : null,
    h('p', { class: 'small' }, 'DNS changes can take up to a day to show everywhere. Check again here after each one.'),
    table);
}

function loading(domain) {
  const ring = s('svg', { viewBox: '0 0 40 40', 'aria-hidden': 'true' },
    s('circle', { cx: 20, cy: 20, r: 16, fill: 'none', stroke: 'var(--clay)', 'stroke-width': 4 }),
    s('circle', { cx: 20, cy: 20, r: 16, fill: 'none', stroke: 'var(--accent)', 'stroke-width': 4, 'stroke-linecap': 'round', 'stroke-dasharray': '30 100' },
      s('animateTransform', { attributeName: 'transform', type: 'rotate', from: '0 20 20', to: '360 20 20', dur: '0.9s', repeatCount: 'indefinite' })));
  return h('p', { class: 'loading' }, ring, `Reading ${domain}'s records…`);
}

let runId = 0;

async function run(domain, selectorText) {
  const id = ++runId; // a newer check replaces this one; its results are dropped when they arrive
  const band = $('#report');
  const out = $('#results');
  const typed = parseSelectors(selectorText);
  band.hidden = false;
  out.replaceChildren(loading(domain));
  band.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
  const resolve = makeResolver({ workerUrl: CONFIG.workerUrl });
  let results;
  try {
    results = await Promise.all([
      checkSpf(domain, resolve), checkDmarc(domain, resolve), checkDkim(domain, resolve, { selectors: typed }),
      checkMx(domain, resolve), checkMtaStsDns(domain, resolve), checkTlsRpt(domain, resolve), checkBimiDns(domain, resolve),
    ]);
  } catch (e) {
    if (id !== runId) return;
    out.replaceChildren(rcard('r-err', 'Something went wrong', 'unknown', null,
      h('p', {}, `Signet hit an error it didn't expect while reading ${domain}'s records, so there is no report. Please try again, and if it keeps happening, open an issue with the domain.`)));
    console.error(e);
    return;
  }
  if (id !== runId) return;
  const [spf, dmarc, dkim, mx, sts, tls, bimi] = results;
  if ([spf, dmarc, mx].every((r) => r.grade === 'unknown')) {
    out.replaceChildren(rcard('r-err', 'The DNS lookups failed', 'unknown', null,
      h('p', {}, 'This browser couldn\'t reach Cloudflare\'s or Google\'s public DNS. A privacy add-on or a company network may be blocking them.'),
      h('p', {}, CONFIG.workerUrl ? 'The backup helper didn\'t answer either.' : 'Try another network, or turn on the optional helper as a backup.')));
    return;
  }
  const sc = scoreReport({ domain, spf, dkim, dmarc, mx, sts, tls });
  out.replaceChildren(renderSummary(domain, spf, dkim, dmarc, sc), renderPath(sc), renderSpf(spf), renderDkim(dkim, typed), renderDmarc(dmarc), renderExtras(mx, sts, tls, bimi, domain, sc, dmarc));
  out.focus({ preventScroll: true });
}

function start() {
  const form = $('#check-form');
  if (!form) return;
  const params = new URLSearchParams(location.search);
  if (params.get('domain')) $('#domain').value = params.get('domain');
  if (params.get('selectors')) $('#selectors').value = params.get('selectors');
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const domain = cleanDomain($('#domain').value);
    $('#domain').value = domain;
    if (!isValidDomain(domain)) { $('#domain-error').textContent = 'Enter a domain like example.com.'; $('#domain').focus(); return; }
    $('#domain-error').textContent = '';
    const sel = $('#selectors').value.trim();
    const q = new URLSearchParams({ domain }); if (sel) q.set('selectors', sel);
    history.replaceState(null, '', `?${q}#report`);
    run(domain, sel);
  });
  document.querySelectorAll('[data-try]').forEach((b) => b.addEventListener('click', () => {
    $('#domain').value = b.dataset.try; $('#selectors').value = '';
    form.dispatchEvent(new Event('submit', { cancelable: true }));
  }));
  if (params.get('domain')) form.dispatchEvent(new Event('submit', { cancelable: true }));
}

start();
