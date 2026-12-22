// Signet's score: 100 points split into small, named checks, so every missing point comes with
// the change that earns it back. Pure functions, no DNS: it reads the results of the checks.

import { orgDomain } from './dmarc.js';

// Providers we can recognise from MX hosts, with the SPF include they document.
// Shown as a suggestion only: the person still checks it with their provider.
export const PROVIDERS = [
  { name: 'Google Workspace', mx: /(^|\.)(google\.com|googlemail\.com)$/i, include: '_spf.google.com' },
  { name: 'Microsoft 365', mx: /\.mail\.protection\.outlook\.com$/i, include: 'spf.protection.outlook.com' },
  { name: 'Zoho Mail', mx: /(^|\.)zoho(mail)?\.(com|eu|in)$/i, include: 'zohomail.com' },
  { name: 'Fastmail', mx: /(^|\.)messagingengine\.com$/i, include: 'spf.messagingengine.com' },
  { name: 'Proton Mail', mx: /(^|\.)protonmail\.ch$/i, include: '_spf.protonmail.ch' },
  { name: 'iCloud Mail', mx: /(^|\.)mail\.icloud\.com$/i, include: 'icloud.com' },
];

export function detectProvider(mxHosts = []) {
  for (const p of PROVIDERS) if (mxHosts.some((h) => p.mx.test(h.host || h))) return p;
  return null;
}

/** Change, add or remove one tag in a DMARC record, keeping the others in order. */
export function setDmarcTag(record, tag, value) {
  const parts = record.split(';').map((p) => p.trim()).filter(Boolean);
  const i = parts.findIndex((p) => p.split('=')[0].trim().toLowerCase() === tag);
  if (value == null) { if (i >= 0) parts.splice(i, 1); }
  else if (i >= 0) parts[i] = `${tag}=${value}`;
  else if (tag === 'p') parts.splice(1, 0, `p=${value}`);
  else parts.push(`${tag}=${value}`);
  return parts.join('; ');
}

const ALL_TERM = /^[+\-~?]?all$/i;

/** The record's all term (`-all`, `~all` ...), or null. Matches whole terms only. */
export function spfAllTerm(record) {
  return String(record || '').trim().split(/\s+/).find((t) => ALL_TERM.test(t)) || null;
}

/**
 * Rewrite an SPF record: drop ptr, replace the all term (or add one) with `all`.
 * A record that ends in redirect= and has no all is left to its redirect: adding an all
 * would make receivers ignore the redirect (RFC 7208 §6.1), so its ending is set there.
 */
export function rewriteSpf(record, { all = '~all', dropPtr = true } = {}) {
  const words = record.trim().split(/\s+/).slice(1);
  const hadAll = words.some((t) => ALL_TERM.test(t));
  const terms = words.filter((t) => !ALL_TERM.test(t)).filter((t) => !(dropPtr && /^[+\-~?]?ptr(:|$)/i.test(t)));
  const redirect = terms.some((t) => /^redirect=/i.test(t));
  return ['v=spf1', ...terms, ...(redirect && !hadAll ? [] : [all])].filter(Boolean).join(' ');
}

/**
 * A broken DMARC record, repaired without losing what the owner set: tags that can't be read
 * are dropped, an unreadable policy becomes p=none, and working report addresses are kept.
 */
export function repairDmarc(record) {
  const POL = /^(none|quarantine|reject)$/i;
  const valid = {
    p: (v) => POL.test(v), sp: (v) => POL.test(v), np: (v) => POL.test(v),
    pct: (v) => /^\d{1,3}$/.test(v) && +v <= 100, adkim: (v) => /^[rs]$/i.test(v), aspf: (v) => /^[rs]$/i.test(v),
    fo: (v) => v.split(':').every((x) => /^[01ds]$/i.test(x.trim())), ri: (v) => /^\d+$/.test(v),
  };
  const out = ['v=DMARC1'];
  const seen = new Set(['v']);
  for (const part of String(record || '').split(';').map((p) => p.trim()).filter(Boolean)) {
    const eq = part.indexOf('=');
    if (eq < 1) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    let v = part.slice(eq + 1).trim();
    if (seen.has(k)) continue;
    if (k === 'rua' || k === 'ruf') {
      v = v.split(',').map((u) => u.trim()).filter((u) => /^mailto:[^!@\s]+@[^!@\s]+(?:!\d+[kmgt]?)?$/i.test(u)).join(',');
      if (!v) continue;
    } else if (valid[k] && !valid[k](v)) continue;
    seen.add(k);
    out.push(`${k}=${v}`);
  }
  if (!seen.has('p')) out.splice(1, 0, 'p=none');
  else { const i = out.findIndex((p) => p.startsWith('p=')); if (i !== 1) out.splice(1, 0, out.splice(i, 1)[0]); }
  return out.join('; ');
}

/** DNS lookups each top-level term of an SPF record costs, biggest first. */
export function lookupCosts(root) {
  const count = (node) => (node?.terms || []).reduce((n, t) => n + (t.counts ? 1 : 0) + (t.child ? count(t.child) : 0), 0);
  return (root?.terms || []).filter((t) => t.counts)
    .map((t) => ({ term: t.raw, lookups: 1 + (t.child ? count(t.child) : 0) }))
    .sort((a, b) => b.lookups - a.lookups);
}

function stsId() {
  const d = new Date();
  return `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, '0')}${String(d.getUTCDate()).padStart(2, '0')}01`;
}

const rec = (host, type, value, note) => ({ host, type, value, note });

// Short names for the score table.
export const LABELS = {
  'spf-record': 'One valid SPF record', 'spf-limit': 'Within 10 lookups', 'spf-all': 'Ends in ~all or -all', 'spf-clean': 'No ptr, no empty lookups',
  'dkim-key': 'A DKIM key found', 'dkim-strong': 'Keys 2048-bit, not in testing',
  'dmarc-record': 'One valid DMARC record', 'dmarc-rua': 'Reports requested and allowed', 'dmarc-pct': 'Policy on all mail (pct=100)', 'dmarc-sp': 'Subdomains not weaker',
  'dmarc-quarantine': 'Policy quarantine or reject', 'dmarc-reject': 'Policy reject',
  'mta-sts': 'MTA-STS published', 'tls-rpt': 'TLS-RPT published',
};

/**
 * Score a set of results. Returns { score, letter, items, steps }:
 * items are every check with max and earned points; steps are the ones not yet earned,
 * in the order it is safe to do them.
 */
export function scoreReport({ domain, spf, dkim, dmarc, mx = { hosts: [] }, sts = {}, tls = {} }) {
  const items = [];
  const add = (it) => items.push({ effort: 'quick', risk: 'safe', records: [], steps: [], ...it, label: LABELS[it.id], done: it.earned >= it.max });
  const noMail = !!mx.nullMx;
  const provider = detectProvider(mx.hosts);
  const spfRec = spf?.root?.record || null;
  const spfBroken = spf?.root?.status === 'error' || (spf?.errors || []).length > 0;
  const spfUnknown = spf?.grade === 'unknown';

  // ---- SPF: 25 ------------------------------------------------------------------------------
  {
    const has = !!spfRec && spf.root.status === 'ok';
    // A record that exists but makes receivers return permerror (a broken include, a loop,
    // a syntax error) doesn't protect anything, so it doesn't earn the record's points.
    const works = has && !spfBroken;
    const suggestion = noMail ? 'v=spf1 -all'
      : provider ? `v=spf1 include:${provider.include} ~all`
      : 'v=spf1 mx ~all';
    add({ id: 'spf-record', area: 'SPF', order: 10, max: 10, earned: works ? 10 : 0, unknown: spfUnknown,
      title: spfRec ? 'Fix the SPF record so receivers can read it' : 'Publish an SPF record',
      why: spfRec ? (spf.root.status === 'error' ? 'There is more than one SPF record, or it can\'t be read. Receivers treat that as a permanent error.' : 'The SPF record has problems receivers can\'t get past.')
        : noMail ? 'This domain says it never receives mail. One line tells receivers it never sends any either.'
        : 'Without SPF, any server can claim to send mail for you.',
      records: spfRec ? [] : [rec(domain, 'TXT', suggestion,
        noMail ? null : provider ? `I picked ${provider.name} from your MX records. Add an include for every other service that sends mail as you (newsletters, billing, helpdesk).` : 'mx lets your own mail servers send. Add an include for every service that sends mail as you.')],
      steps: spf?.root?.status === 'error' ? ['Merge every v=spf1 record at this name into one record, then delete the others.']
        : spfRec ? [...(spf?.errors || []).slice(0, 5), 'Fix each of these, then check again.'] : [] });

    const over = (spf?.lookups || 0) > 10 || (spf?.voids || 0) > 2;
    const costs = lookupCosts(spf?.root);
    add({ id: 'spf-limit', area: 'SPF', order: 11, max: 5, earned: has && !over ? 5 : 0, unknown: spfUnknown, coveredBy: has ? null : 'spf-record',
      title: `Bring SPF under 10 lookups (it uses ${spf?.lookups ?? 0})`,
      why: 'Past 10 DNS lookups, receivers stop checking and SPF fails for every message, the genuine ones too.',
      effort: 'some work',
      steps: [
        ...costs.slice(0, 5).map((c) => `${c.term} costs ${c.lookups} lookup${c.lookups === 1 ? '' : 's'}.`),
        'Remove includes for services you no longer use.',
        'Or replace an include with the ip4:/ip6: ranges it lists ("flattening"). Those ranges change, so recheck them every few months.',
      ] });

    const all = spf?.all;
    const goodAll = all === '~' || all === '-';
    const wantAll = noMail || dmarc?.policy === 'reject' ? '-all' : '~all';
    add({ id: 'spf-all', area: 'SPF', order: 12, chain: 'spf', apply: (r) => rewriteSpf(r, { all: wantAll, dropPtr: false }), max: 5, earned: has && goodAll ? 5 : 0, unknown: spfUnknown, coveredBy: has ? null : 'spf-record',
      title: `End the SPF record with ${wantAll}`,
      why: all === '+' ? '+all lets every server on the internet pass SPF for you.' : all === '?' ? '?all gives receivers nothing to act on.' : 'Without an all at the end, mail from unlisted servers gets a neutral result.',
      risk: wantAll === '-all' ? 'watch' : 'safe',
      riskNote: wantAll === '-all' ? 'Check that every service that sends as you is listed first, or its mail will fail SPF.' : null,
      records: spfRec ? [rec(domain, 'TXT', rewriteSpf(spfRec, { all: wantAll }))] : [] });

    const ptr = (spf?.warnings || []).some((w) => /ptr/.test(w));
    const longRec = (spf?.warnings || []).some((w) => /characters long/.test(w));
    add({ id: 'spf-clean', area: 'SPF', order: 13, chain: 'spf', apply: ptr ? (r) => rewriteSpf(r, { all: spfAllTerm(r) || (goodAll ? `${all}all` : wantAll) }) : null, max: 5, earned: has && !ptr && !longRec && (spf?.voids || 0) === 0 ? 5 : 0, unknown: spfUnknown, coveredBy: has ? null : 'spf-record',
      title: 'Tidy the SPF record',
      why: [ptr && 'It uses ptr, which RFC 7208 says not to use.', (spf?.voids || 0) > 0 && `${spf.voids} of its lookups find nothing.`, longRec && 'It is long enough to cause DNS trouble.'].filter(Boolean).join(' ') || 'Remove anything that doesn\'t list a sender.',
      records: spfRec && ptr ? [rec(domain, 'TXT', rewriteSpf(spfRec, { all: goodAll ? `${all}all` : wantAll }))] : [],
      steps: (spf?.voids || 0) > 0 ? ['Remove a, mx, include or exists terms that point at names with no records.'] : [] });
  }

  // ---- DKIM: 25 -----------------------------------------------------------------------------
  {
    const found = dkim?.found || [];
    const good = found.filter((k) => !k.revoked && (k.grade === 'pass' || k.grade === 'warn'));
    add({ id: 'dkim-key', area: 'DKIM', order: 20, max: 15, earned: noMail || good.length ? 15 : 0,
      title: dkim?.grade === 'unknown' ? 'Tell Signet your DKIM selector, or turn DKIM on' : 'Turn on DKIM signing',
      why: dkim?.grade === 'unknown'
        ? 'No key was found at the 40 common selector names. If you already sign, enter your selector above to get these points.'
        : 'DKIM signs every message so receivers can tell it really came from you. DMARC needs SPF or DKIM to pass, and DKIM survives forwarding where SPF doesn\'t.',
      effort: 'some work',
      steps: [
        `Turn on DKIM in ${provider ? `your ${provider.name} admin settings` : 'your mail provider\'s admin settings'}. It gives you a TXT or CNAME record to publish.`,
        'Publish that record, then switch signing on.',
        'Do the same for each service that sends mail as you (newsletters, billing, helpdesk).',
        'Find the selector in a sent message\'s DKIM-Signature header (s=) and check it here.',
      ] });
    const weak = found.filter((k) => !k.revoked && (k.testing || (k.keyType === 'rsa' && k.bits && k.bits < 2048)));
    add({ id: 'dkim-strong', area: 'DKIM', order: 21, max: 10, earned: noMail || (good.length && !weak.length) ? 10 : 0, coveredBy: good.length ? null : 'dkim-key',
      title: weak.length ? `Upgrade ${weak.map((k) => k.selector).join(', ')} to a 2048-bit key` : 'Use 2048-bit DKIM keys',
      why: weak.some((k) => k.testing) ? 't=y marks a key as testing; receivers may ignore its signatures.' : 'Keys under 2048 bits are considered weak.',
      effort: 'some work', risk: 'watch',
      riskNote: 'Publish the new key under a new selector, switch signing to it, and remove the old key a week later, so no mail is caught between keys.',
      steps: weak.some((k) => k.testing) ? ['Remove t=y from the key record once signing works.'] : ['Generate a 2048-bit key in your provider\'s DKIM settings.'] });
  }

  // ---- DMARC: 40 ----------------------------------------------------------------------------
  {
    const has = !!dmarc?.record && !(dmarc?.errors || []).length && !(dmarc.findings || []).some((f) => /DMARC records found/.test(f.text));
    const at = dmarc?.inherited ? dmarc.queried : `_dmarc.${domain}`;
    const starter = `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}`;
    const broken = !!dmarc?.record && (dmarc.errors || []).length > 0;
    const base = !dmarc?.record ? starter : broken ? repairDmarc(dmarc.record) : dmarc.record;
    // An inherited record is the parent's: its p= protects the parent, so subdomain steps change sp=.
    const polTag = dmarc?.inherited ? 'sp' : 'p';
    const unknown = dmarc?.grade === 'unknown';
    const inheritNote = dmarc?.inherited ? `This domain uses ${orgDomain(domain)}'s record, so change it there.` : null;

    add({ id: 'dmarc-record', area: 'DMARC', order: 30, max: 10, earned: has ? 10 : 0, unknown,
      title: dmarc?.record ? 'Fix the DMARC record' : 'Publish a DMARC record',
      why: dmarc?.record ? 'Receivers ignore a DMARC record they can\'t read, or more than one.' : 'DMARC tells receivers what to do with mail that fails SPF and DKIM, and sends you reports on who sends as you.',
      records: [rec(dmarc?.record ? at : `_dmarc.${domain}`, 'TXT', base,
        broken ? 'The same record with the parts receivers can\'t read taken out. Keep exactly one v=DMARC1 record at this name.' : dmarc?.record ? 'Keep exactly one v=DMARC1 record at this name.' : 'Start at p=none: nothing changes for your mail yet, and the reports start arriving. Make sure the rua address is a mailbox someone reads, or use a DMARC report service.')] });

    const ruaOk = (dmarc?.rua || []).length > 0 && (dmarc?.external || []).every((e) => e.authorised);
    const ext = (dmarc?.external || []).filter((e) => !e.authorised && !e.failed);
    // A permission lookup that failed is "couldn't check", never a reason to replace a working rua.
    const ruaUnknown = !ruaOk && !ext.length && (dmarc?.external || []).some((e) => e.failed);
    add({ id: 'dmarc-rua', area: 'DMARC', order: 31, chain: ext.length ? null : 'dmarc', apply: (r) => setDmarcTag(r, 'rua', `mailto:dmarc-reports@${orgDomain(domain)}`), max: 5, earned: has && ruaOk ? 5 : 0, unknown: unknown || ruaUnknown, coveredBy: has ? null : 'dmarc-record',
      title: ext.length ? 'Let your report provider receive reports' : 'Ask for DMARC reports',
      why: ext.length ? `Reports go to ${ext.map((e) => e.domain).join(', ')}, which hasn't published permission, so receivers won't send them.` : 'Reports show every server sending mail as you. You need them before tightening the policy.',
      records: ext.length ? ext.map((e) => rec(e.record, 'TXT', 'v=DMARC1', `The owner of ${e.domain} publishes this, not you. Report services usually do it when you sign up.`))
        : has ? [rec(at, 'TXT', setDmarcTag(base, 'rua', `mailto:dmarc-reports@${orgDomain(domain)}`), inheritNote)] : [] });

    const t = dmarc?.tags || {};
    const rank = { none: 0, quarantine: 1, reject: 2 };
    const pctOk = t.pct === undefined || +t.pct === 100;
    const spOk = !!dmarc?.inherited || !t.sp || (rank[(t.sp || '').toLowerCase()] ?? -1) >= (rank[(t.p || '').toLowerCase()] ?? 0);
    add({ id: 'dmarc-pct', area: 'DMARC', order: 32, chain: 'dmarc', apply: (r) => setDmarcTag(r, 'pct', null), max: 5, earned: has && pctOk ? 5 : 0, unknown, coveredBy: has ? null : 'dmarc-record',
      title: 'Apply the policy to all failing mail (pct=100)',
      why: `pct=${t.pct} only applies the policy to that share of failing mail.`,
      risk: 'watch', riskNote: 'Raise it once the reports show your real senders passing.',
      records: has && !pctOk ? [rec(at, 'TXT', setDmarcTag(dmarc.record, 'pct', null), inheritNote)] : [] });
    add({ id: 'dmarc-sp', area: 'DMARC', order: 33, chain: 'dmarc', apply: (r) => setDmarcTag(r, 'sp', null), max: 5, earned: has && spOk ? 5 : 0, unknown, coveredBy: has ? null : 'dmarc-record',
      title: 'Give subdomains the same policy',
      why: `sp=${t.sp} is weaker than p=${t.p}, so anyone can forge mail from any subdomain.`,
      risk: 'watch', riskNote: 'If a subdomain sends real mail (news.example.com, for example), make sure it passes SPF or DKIM first.',
      records: has && !spOk ? [rec(at, 'TXT', setDmarcTag(dmarc.record, 'sp', null), inheritNote)] : [] });

    const p = (dmarc?.policy || '').toLowerCase();
    const enforce = noMail ? 'reject' : null;
    add({ id: 'dmarc-quarantine', area: 'DMARC', order: 90, chain: 'dmarc', apply: (r) => setDmarcTag(r, polTag, enforce || 'quarantine'), max: 10, earned: has && (p === 'quarantine' || p === 'reject') ? 10 : 0, unknown,
      title: `Move DMARC to ${polTag}=${noMail ? 'reject' : 'quarantine'}`,
      why: 'Until the policy says quarantine or reject, forged mail that fails every check is still delivered.',
      effort: 'careful', risk: noMail ? 'safe' : 'blocks',
      riskNote: noMail ? null : 'Do this last. Real mail from any sender that fails both SPF and DKIM will go to spam. Read a couple of weeks of reports first, and fix every sender you recognise.',
      records: [rec(at, 'TXT', setDmarcTag(base, polTag, enforce || 'quarantine'), inheritNote)] });
    add({ id: 'dmarc-reject', area: 'DMARC', order: 91, chain: 'dmarc', apply: (r) => setDmarcTag(r, polTag, 'reject'), max: 5, earned: has && p === 'reject' ? 5 : 0, unknown, coveredBy: noMail ? 'dmarc-quarantine' : null,
      title: `Then move DMARC to ${polTag}=reject`,
      why: 'Reject refuses forged mail outright instead of filing it in spam.',
      effort: 'careful', risk: noMail ? 'safe' : 'blocks',
      riskNote: noMail ? null : 'Wait until quarantine has run for a few weeks with no real mail going to spam.',
      records: [rec(at, 'TXT', setDmarcTag(base, polTag, 'reject'), inheritNote)] });
  }

  // (the chained records are rebuilt below, once the steps are in order)

  // ---- Delivery extras: 10 ------------------------------------------------------------------
  // TLS-RPT comes first: it is one record, and its reports are how you know MTA-STS is safe to enforce.
  {
    const id = stsId();
    const mxLines = (mx.hosts || []).map((h) => `mx: ${h.host}`).join('\n') || 'mx: mail.' + domain;
    add({ id: 'tls-rpt', area: 'Extras', order: 40, max: 5, earned: noMail || tls.record ? 5 : 0,
      title: 'Add TLS-RPT',
      why: 'TLS-RPT sends you a daily report when other servers can\'t deliver to you securely. You need it to switch MTA-STS to enforce safely.',
      records: [rec(`_smtp._tls.${domain}`, 'TXT', `v=TLSRPTv1; rua=mailto:tls-reports@${orgDomain(domain)}`,
        'Use a mailbox someone reads, or a TLS report service\'s address. Reports arrive once a day as JSON attachments, and only from servers that had something to report.')] });
    add({ id: 'mta-sts', area: 'Extras', order: 41, max: 5, earned: noMail || (sts.record && sts.id) ? 5 : 0,
      title: 'Add MTA-STS',
      why: 'MTA-STS makes other servers insist on encrypted delivery to you, so mail can\'t be read or redirected on the way.',
      effort: 'some work', risk: 'safe',
      riskNote: 'Start in mode: testing. Nothing is refused in testing mode; failures only show up in your TLS reports.',
      records: [
        rec(`https://mta-sts.${domain}/.well-known/mta-sts.txt`, 'FILE', `version: STSv1\nmode: testing\n${mxLines}\nmax_age: 604800`,
          'The mx lines are your current MX hosts. Update them, and the id below, whenever your MX records change.'),
        rec(`_mta-sts.${domain}`, 'TXT', `v=STSv1; id=${id}`, 'Change the id every time you change the policy file, or senders keep the old one.'),
      ],
      steps: [
        `Set up mta-sts.${domain} on any static web host with HTTPS, such as GitHub Pages or Cloudflare Pages, and add the DNS record (usually a CNAME) that host asks for.`,
        'Serve the policy file below at /.well-known/mta-sts.txt as plain text, with a valid certificate for that name.',
        'Publish the _mta-sts TXT record. It tells senders a policy exists; this step\'s points come from that record.',
        'Once a couple of weeks of TLS reports show no failures, change mode: testing to mode: enforce, raise max_age (86400 to 31557600 is usual), and change the id.',
      ] });
  }

  const score = items.reduce((n, i) => n + (i.done ? i.max : 0), 0);
  const letter = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  // A step's gain includes the checks its suggested record also satisfies.
  const open = items.filter((i) => !i.done);
  const byId = Object.fromEntries(items.map((i) => [i.id, i]));
  for (const i of open) i.gain = i.max - i.earned;
  for (const i of open) if (i.coveredBy && byId[i.coveredBy] && !byId[i.coveredBy].done) byId[i.coveredBy].gain += i.gain;
  const steps = open.filter((i) => !i.unknown && !(i.coveredBy && byId[i.coveredBy] && !byId[i.coveredBy].done)).sort((a, b) => a.order - b.order);
  const unchecked = open.filter((i) => i.unknown);

  // Steps that edit the same record build on each other, so each shows the record as it
  // should read after that step and every one before it.
  const start = {
    spf: spf?.root?.status === 'ok' ? spfRec : null,
    dmarc: !dmarc?.record ? `v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}` : (dmarc.errors || []).length ? repairDmarc(dmarc.record) : dmarc.record,
  };
  const host = { spf: domain, dmarc: dmarc?.inherited ? dmarc.queried : `_dmarc.${domain}` };
  const cur = { ...start };
  for (const st of steps) {
    if (!st.chain || !st.apply || !cur[st.chain]) continue;
    cur[st.chain] = st.apply(cur[st.chain]);
    const note = st.records[0]?.note;
    st.records = [rec(host[st.chain], 'TXT', cur[st.chain], note)];
  }
  return { score, letter, items, steps, unchecked, max: items.reduce((n, i) => n + i.max, 0) };
}

/** What BIMI needs from DMARC before receivers will show a logo. Returns the problems, empty when ready. */
export function bimiBlockers(dmarc) {
  const t = dmarc?.tags || {};
  const p = (dmarc?.policy || '').toLowerCase();
  const out = [];
  if (!dmarc?.record) out.push('Publish a DMARC record first.');
  else {
    if (p !== 'quarantine' && p !== 'reject') out.push(`DMARC must be at p=quarantine or p=reject (it is p=${p || 'none'}).`);
    if (t.pct !== undefined && +t.pct !== 100) out.push(`DMARC must apply to all mail: remove pct=${t.pct}.`);
    if ((t.sp || '').toLowerCase() === 'none') out.push('DMARC sp=none leaves subdomains unprotected; remove it or raise it.');
  }
  return out;
}

/**
 * How to add each delivery extra, for the report's Delivery extras card.
 * MTA-STS and TLS-RPT reuse the score's steps, so the card and the path to 100 always agree.
 * Each guide is null when there is nothing to add.
 */
export function extrasGuide({ domain, mx = { hosts: [] }, bimi = {}, dmarc = {}, items = [] }) {
  const byId = Object.fromEntries(items.map((i) => [i.id, i]));
  const fromItem = (i) => (!i || i.done ? null : { points: i.max - i.earned, why: i.why, riskNote: i.riskNote, records: i.records, steps: i.steps || [] });
  const noMail = !!mx.nullMx;
  let mxGuide = null;
  if (!noMail && !(mx.hosts || []).length && mx.grade !== 'unknown') {
    mxGuide = { points: 0, why: 'MX records say which servers accept mail for this domain. They don\'t change the score, but without them nobody can reach you.',
      records: [rec(domain, 'MX', '0 .', 'Only if this domain never receives mail (null MX, RFC 7505). It also lowers what SPF and DMARC need for 100.')],
      steps: ['Add the MX records your mail provider gives you in its domain setup page, with the priorities it lists.',
        'Or, if this domain never receives mail, publish the null MX record below instead.'] };
  }
  let bimiGuide = null;
  if (!noMail && !bimi.record) {
    const blockers = bimiBlockers(dmarc);
    bimiGuide = { points: 0, blockers,
      why: 'BIMI shows your logo next to your mail in inboxes that support it. It doesn\'t change the score: it is branding, built on top of DMARC enforcement.',
      records: [rec(`default._bimi.${domain}`, 'TXT', `v=BIMI1; l=https://${domain}/bimi/logo.svg; a=`,
        'Any https:// address works for l=; this path is only an example. Leave a= empty until you have a certificate.')],
      steps: [
        'Make a square SVG of your logo in the SVG Tiny Portable/Secure (SVG Tiny PS) profile: no scripts, no external links, a solid background, and a title element. Most design tools need a converter for this.',
        'Host it over HTTPS at a stable address.',
        'Publish the BIMI record with that address in l=.',
        'Gmail and Apple Mail only show the logo with a Verified Mark Certificate (VMC) or Common Mark Certificate (CMC) from a certificate authority. Put the certificate\'s https:// address in a= once you have one. Some other inboxes show the logo without one.',
      ] };
  }
  return { mx: mxGuide, tls: noMail ? null : fromItem(byId['tls-rpt']), sts: noMail ? null : fromItem(byId['mta-sts']), bimi: bimiGuide };
}
