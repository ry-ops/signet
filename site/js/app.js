import { CONFIG } from './config.js';
import { makeResolver, cleanDomain, isValidDomain } from './dns.js';
import { checkSpf, LOOKUP_LIMIT } from './spf.js';
import { checkDmarc } from './dmarc.js';
import { checkDkim, parseSelectors, COMMON_SELECTORS } from './dkim.js';
import { checkMx, checkMtaStsDns, checkTlsRpt, checkBimiDns, overall } from './extras.js';

const $ = (sel, root = document) => root.querySelector(sel);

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

const LABEL = { pass: 'Pass', warn: 'Needs work', fail: 'Fail', unknown: 'Unknown', info: 'Optional' };

function badge(grade) { return h('span', { class: `badge ${grade}` }, LABEL[grade] || grade); }

function findingList(findings) {
  if (!findings?.length) return null;
  return h('ul', { class: 'findings' }, findings.map((f) => h('li', { class: f.level },
    h('span', { class: 'dot', 'aria-hidden': 'true' }),
    h('div', {}, h('p', {}, f.text), f.fix ? h('p', { class: 'fix' }, h('strong', {}, 'Fix: '), f.fix) : null))));
}

function recordBox(label, text) {
  if (!text) return null;
  const pre = h('code', {}, text);
  const copy = h('button', { class: 'copy', type: 'button', onclick: async () => { try { await navigator.clipboard.writeText(text); copy.textContent = 'Copied'; setTimeout(() => (copy.textContent = 'Copy'), 1500); } catch { /* clipboard blocked */ } } }, 'Copy');
  return h('div', { class: 'record' }, h('div', { class: 'record-head' }, h('span', {}, label), copy), pre);
}

function card(id, title, grade, ...body) {
  return h('section', { class: 'card', id }, h('header', {}, h('h3', {}, title), badge(grade)), ...body);
}

function spfTree(node, depth = 0) {
  if (!node) return null;
  const head = h('div', { class: 'tree-head' },
    h('span', { class: 'tree-domain' }, node.domain),
    node.via ? h('span', { class: 'tree-via' }, node.via) : null,
    node.status !== 'ok' ? h('span', { class: `tree-status ${node.status}` }, { none: 'no SPF record', error: 'error', dnsfail: 'lookup failed' }[node.status] || node.status) : null);
  const terms = node.terms?.length ? h('ul', { class: 'terms' }, node.terms.map((t) => h('li', {},
    h('code', { class: t.counts ? 'counts' : '' }, t.raw),
    t.counts ? h('span', { class: 'lk', title: 'Counts toward the 10-lookup limit' }, '1 lookup') : null,
    t.note ? h('span', { class: 'note' }, t.note) : null,
    t.child ? spfTree(t.child, depth + 1) : null))) : null;
  return h('div', { class: 'tree' }, head, ...(node.notes || []).map((n) => h('p', { class: 'note' }, n)), terms);
}

function renderSpf(r) {
  const meter = r.root?.record ? h('div', { class: 'meter', role: 'img', 'aria-label': `${r.lookups} of ${LOOKUP_LIMIT} DNS lookups used` },
    h('div', { class: 'meter-bar' }, h('span', { style: `width:${Math.min(100, (r.lookups / LOOKUP_LIMIT) * 100)}%`, class: r.lookups > LOOKUP_LIMIT ? 'over' : r.lookups >= 8 ? 'near' : '' })),
    h('span', {}, `${r.lookups} / ${LOOKUP_LIMIT} lookups`), h('span', {}, `${r.voids} void`)) : null;
  return card('spf', 'SPF', r.grade, h('p', { class: 'lede' }, 'Which servers may send mail for this domain.'),
    meter, findingList(r.findings), recordBox(`TXT at ${r.domain}`, r.root?.record),
    r.root?.record ? h('details', {}, h('summary', {}, 'Every include, expanded'), spfTree(r.root)) : null);
}

function renderDmarc(r) {
  const rows = r.tags ? Object.entries(r.tags).map(([k, v]) => h('tr', {}, h('th', { scope: 'row' }, k), h('td', {}, v), h('td', {}, TAG_HELP[k] || ''))) : [];
  return card('dmarc', 'DMARC', r.grade, h('p', { class: 'lede' }, 'What receivers should do with mail that fails SPF and DKIM, and where to send reports.'),
    findingList(r.findings), recordBox(`TXT at ${r.queried}`, r.record),
    rows.length ? h('details', {}, h('summary', {}, 'Every tag, explained'), h('table', {}, h('tbody', {}, rows))) : null);
}

const TAG_HELP = {
  v: 'Version. Always DMARC1.', p: 'Policy for this domain: none, quarantine or reject.', sp: 'Policy for subdomains.', np: 'Policy for subdomains that don\'t exist (newer DMARCbis tag).',
  pct: 'Share of failing mail the policy applies to.', rua: 'Where daily aggregate reports go.', ruf: 'Where per-message failure reports go (few receivers send them).',
  adkim: 'DKIM alignment: r relaxed, s strict.', aspf: 'SPF alignment: r relaxed, s strict.', fo: 'When to send failure reports.', rf: 'Failure report format.', ri: 'Seconds between aggregate reports.', t: 'Testing flag (DMARCbis).', psd: 'Public suffix domain flag (DMARCbis).',
};

function renderDkim(r, typed) {
  const keys = r.found.map((k) => h('div', { class: 'key' },
    h('div', { class: 'key-head' }, h('code', {}, `${k.selector}._domainkey`), badge(k.grade),
      h('span', { class: 'key-meta' }, k.revoked ? 'revoked' : `${k.keyType.toUpperCase()}${k.bits ? ` · ${k.bits} bit` : ''}${k.cname ? ` · via ${k.cname}` : ''}`)),
    findingList(k.findings.filter((f) => f.level !== 'pass')), recordBox(`TXT at ${k.name}`, k.record)));
  return card('dkim', 'DKIM', r.grade,
    h('p', { class: 'lede' }, typed.length ? `Checked ${typed.length} selector${typed.length === 1 ? '' : 's'} you entered and ${COMMON_SELECTORS.length} common ones.` : `Checked ${COMMON_SELECTORS.length} common selectors. Enter yours above for a sure answer.`),
    findingList(r.findings), ...keys);
}

function renderExtras(mx, sts, tls, bimi, domain) {
  const stsBox = h('div', { id: 'sts-policy' });
  const bimiBox = h('div', { id: 'bimi-logo' });
  const list = mx.hosts.length && !mx.nullMx ? h('ol', { class: 'mx' }, mx.hosts.map((m) => h('li', {}, h('code', {}, m.host), h('span', {}, ` priority ${m.pref}`)))) : null;
  const el = h('section', { class: 'card extras', id: 'more' }, h('header', {}, h('h3', {}, 'Delivery extras'), h('span', { class: 'badge info' }, 'Bonus')),
    h('div', { class: 'grid2' },
      h('div', {}, h('h4', {}, 'MX ', badge(mx.grade)), findingList(mx.findings), list,
        h('p', { class: 'small' }, mx.dnssec ? 'DNSSEC: the resolver validated these answers.' : 'DNSSEC: not validated (unsigned, or the resolver did not say).')),
      h('div', {}, h('h4', {}, 'MTA-STS ', badge(sts.grade)), findingList(sts.findings), recordBox(`TXT at _mta-sts.${domain}`, sts.record), stsBox),
      h('div', {}, h('h4', {}, 'TLS-RPT ', badge(tls.grade)), findingList(tls.findings), recordBox(`TXT at _smtp._tls.${domain}`, tls.record)),
      h('div', {}, h('h4', {}, 'BIMI ', badge(bimi.grade)), findingList(bimi.findings), recordBox(`TXT at default._bimi.${domain}`, bimi.record), bimiBox)));
  if (sts.record) workerCheck(`/mta-sts?domain=${encodeURIComponent(domain)}`, stsBox, (j) => j.ok
    ? [h('p', { class: 'ok' }, `Policy file found: mode ${j.policy.mode}, ${j.policy.mx.length} mx line${j.policy.mx.length === 1 ? '' : 's'}, max_age ${j.policy.maxAge}s.`), ...(j.warnings || []).map((w) => h('p', { class: 'warn' }, w)), recordBox(j.url, j.text)]
    : [h('p', { class: 'bad' }, `Policy file problem: ${j.error || (j.policy?.errors || []).join(' ')}`)]);
  if (bimi.record && bimi.logo) workerCheck(`/bimi?domain=${encodeURIComponent(domain)}`, bimiBox, (j) => [
    j.svg ? h('img', { class: 'bimi', alt: 'BIMI logo', src: 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(j.svg), width: 64, height: 64 }) : null,
    j.error ? h('p', { class: 'bad' }, j.error) : null,
    j.checks ? h('ul', { class: 'checks' }, j.checks.map((c) => h('li', { class: c.ok ? 'ok' : 'bad' }, `${c.ok ? '✓' : '✗'} ${c.text}`))) : null]);
  return el;
}

async function workerCheck(path, box, render) {
  if (!CONFIG.workerUrl) {
    box.append(h('p', { class: 'small' }, 'Fetching this file needs the optional Worker: browsers block reading it from another site.'));
    return;
  }
  box.append(h('p', { class: 'small' }, 'Checking…'));
  try {
    const res = await fetch(CONFIG.workerUrl.replace(/\/$/, '') + path);
    const j = await res.json();
    box.replaceChildren(...render(j).filter(Boolean));
  } catch { box.replaceChildren(h('p', { class: 'warn' }, 'The Worker didn\'t answer, so this part was skipped.')); }
}

function renderSummary(domain, spf, dkim, dmarc) {
  const g = overall({ spf, dmarc, dkim });
  const line = g.letter === 'A' ? 'Strong. Spoofing this domain is hard.' : g.letter === 'B' ? 'Good, with a few things to tighten.' : g.letter === 'C' ? 'Partly protected. Others can still spoof this domain in places.' : 'Weak. This domain is easy to spoof.';
  return h('section', { class: 'summary', 'aria-live': 'polite' },
    h('div', { class: `grade g${g.letter}` }, g.letter),
    h('div', {}, h('h2', {}, domain), h('p', {}, line),
      h('ul', { class: 'pills' }, [['SPF', spf.grade, '#spf'], ['DKIM', dkim.grade, '#dkim'], ['DMARC', dmarc.grade, '#dmarc']].map(([n, gr, href]) => h('li', {}, h('a', { href, class: `pill ${gr}` }, `${n}: ${LABEL[gr]}`))))));
}

async function run(domain, selectorText) {
  const out = $('#results');
  const typed = parseSelectors(selectorText);
  out.replaceChildren(h('p', { class: 'loading' }, h('span', { class: 'spinner', 'aria-hidden': 'true' }), `Checking ${domain}…`));
  const resolve = makeResolver({ workerUrl: CONFIG.workerUrl });
  const [spf, dmarc, dkim, mx, sts, tls, bimi] = await Promise.all([
    checkSpf(domain, resolve), checkDmarc(domain, resolve), checkDkim(domain, resolve, { selectors: typed }),
    checkMx(domain, resolve), checkMtaStsDns(domain, resolve), checkTlsRpt(domain, resolve), checkBimiDns(domain, resolve),
  ]);
  const allFailed = [spf, dmarc].every((r) => r.grade === 'unknown') && mx.grade === 'unknown';
  if (allFailed) {
    out.replaceChildren(h('div', { class: 'card' }, h('h3', {}, 'DNS lookups failed'),
      h('p', {}, 'This browser couldn\'t reach Cloudflare\'s or Google\'s public DNS. A privacy extension or a company network may be blocking them.'),
      h('p', {}, CONFIG.workerUrl ? 'The Worker fallback didn\'t answer either.' : 'Try another network, or set up the optional Worker as a fallback.')));
    return;
  }
  out.replaceChildren(renderSummary(domain, spf, dkim, dmarc), renderSpf(spf), renderDkim(dkim, typed), renderDmarc(dmarc), renderExtras(mx, sts, tls, bimi, domain));
  out.focus();
}

function start() {
  document.title = `${CONFIG.name}: check SPF, DKIM and DMARC`;
  const form = $('#check');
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
    history.replaceState(null, '', `?${q}`);
    run(domain, sel);
  });
  if (params.get('domain')) form.dispatchEvent(new Event('submit', { cancelable: true }));
  setupBrand();
}

async function setupBrand() {
  const share = (u) => () => window.open(u, '_blank', 'noopener');
  const page = location.origin + location.pathname;
  const text = encodeURIComponent(`${CONFIG.name}: check any domain's SPF, DKIM and DMARC in the browser`);
  $('#share-li')?.addEventListener('click', share(`https://www.linkedin.com/sharing/share-offsite/?url=${encodeURIComponent(page)}`));
  $('#share-bsky')?.addEventListener('click', share(`https://bsky.app/intent/compose?text=${text}%20${encodeURIComponent(page)}`));
  $('#share-x')?.addEventListener('click', share(`https://twitter.com/intent/tweet?text=${text}&url=${encodeURIComponent(page)}`));
  $('#share-copy')?.addEventListener('click', async (e) => { try { await navigator.clipboard.writeText(page); e.currentTarget.textContent = 'Link copied'; } catch { /* blocked */ } });
  document.querySelectorAll('[data-repo-link]').forEach((a) => (a.href = `https://github.com/${CONFIG.repo}`));
  try {
    const res = await fetch(`https://api.github.com/repos/${CONFIG.repo}`, { headers: { accept: 'application/vnd.github+json' } });
    if (!res.ok) return;
    const j = await res.json();
    document.querySelectorAll('[data-stars]').forEach((el) => (el.textContent = Number(j.stargazers_count || 0).toLocaleString()));
  } catch { /* star count is decoration */ }
}

start();
