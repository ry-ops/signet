// DMARC (RFC 7489, with notes on the newer DMARCbis tags).

const MAX_REPORT_DOMAINS = 10;
const KNOWN_TAGS = new Set(['v', 'p', 'sp', 'np', 'pct', 'rua', 'ruf', 'adkim', 'aspf', 'fo', 'rf', 'ri', 't', 'psd']);
// Second-level labels that usually sit under a country code (co.uk, com.au ...).
// This is a small heuristic, not the full Public Suffix List.
const SECOND_LEVEL = new Set(['co', 'com', 'net', 'org', 'gov', 'ac', 'edu', 'or', 'ne', 'go', 'gob', 'mil', 'nic', 'ltd', 'plc', 'sch', 'nhs', 'police', 'id', 'in']);

export function orgDomain(domain) {
  const labels = domain.split('.');
  if (labels.length <= 2) return domain;
  const tld = labels[labels.length - 1];
  const sld = labels[labels.length - 2];
  if (tld.length === 2 && SECOND_LEVEL.has(sld)) return labels.slice(-3).join('.');
  return labels.slice(-2).join('.');
}

export function pickDmarc(txts) {
  return txts.filter((t) => /^v\s*=\s*DMARC1\s*(;|$)/i.test(t.trim()));
}

export function parseDmarc(record) {
  const tags = {};
  const errors = [];
  const warnings = [];
  const parts = record.split(';').map((p) => p.trim()).filter(Boolean);
  parts.forEach((p, i) => {
    const eq = p.indexOf('=');
    if (eq < 1) { errors.push(`"${p}" isn't a tag=value pair.`); return; }
    const k = p.slice(0, eq).trim().toLowerCase();
    const v = p.slice(eq + 1).trim();
    if (i === 0 && k !== 'v') errors.push('The record must start with v=DMARC1.');
    if (k in tags) warnings.push(`The ${k}= tag appears more than once; receivers use the first.`);
    else tags[k] = v;
    if (!KNOWN_TAGS.has(k)) warnings.push(`"${k}" isn't a DMARC tag, so receivers ignore it.`);
  });
  if (!tags.p) errors.push('The p= tag (the policy) is missing. Receivers ignore a DMARC record without it, unless rua is set.');
  else if (!/^(none|quarantine|reject)$/i.test(tags.p)) errors.push(`p=${tags.p} isn't valid; use none, quarantine or reject.`);
  if (tags.sp && !/^(none|quarantine|reject)$/i.test(tags.sp)) errors.push(`sp=${tags.sp} isn't valid.`);
  if (tags.np && !/^(none|quarantine|reject)$/i.test(tags.np)) errors.push(`np=${tags.np} isn't valid.`);
  if (tags.pct !== undefined && !(/^\d{1,3}$/.test(tags.pct) && +tags.pct <= 100)) errors.push(`pct=${tags.pct} must be a whole number from 0 to 100.`);
  for (const k of ['adkim', 'aspf']) if (tags[k] && !/^[rs]$/i.test(tags[k])) errors.push(`${k}=${tags[k]} must be r (relaxed) or s (strict).`);
  if (tags.fo && !tags.fo.split(':').every((x) => /^[01ds]$/i.test(x.trim()))) errors.push(`fo=${tags.fo} must be 0, 1, d or s, separated by colons.`);
  if (tags.ri && !/^\d+$/.test(tags.ri)) errors.push(`ri=${tags.ri} must be a number of seconds.`);
  const rua = parseUris(tags.rua, 'rua', errors);
  const ruf = parseUris(tags.ruf, 'ruf', errors);
  return { tags, rua, ruf, errors, warnings };
}

function parseUris(value, tag, errors) {
  if (!value) return [];
  return value.split(',').map((u) => u.trim()).filter(Boolean).map((u) => {
    const m = u.match(/^mailto:([^!]+)(?:!(\d+[kmgt]?))?$/i);
    if (!m) { errors.push(`${tag}: "${u}" should look like mailto:reports@example.com.`); return { uri: u, valid: false }; }
    const address = m[1];
    const domain = address.split('@')[1]?.toLowerCase() || '';
    if (!domain) errors.push(`${tag}: "${u}" has no domain.`);
    return { uri: u, address, domain, valid: !!domain, size: m[2] || null };
  });
}

/**
 * Look up and grade DMARC for a domain.
 */
export async function checkDmarc(domain, resolve) {
  const result = { domain, queried: `_dmarc.${domain}`, record: null, inherited: false, findings: [] };
  let r = await resolve(`_dmarc.${domain}`, 'TXT');
  if (r.status === 'ERROR' || r.status === 'SERVFAIL') {
    result.grade = 'unknown';
    result.findings.push({ level: 'warn', text: `The DNS lookup for _dmarc.${domain} failed, so DMARC could not be checked.` });
    return result;
  }
  let recs = pickDmarc(r.answers.map((a) => a.data));
  const org = orgDomain(domain);
  if (!recs.length && org !== domain) {
    const r2 = await resolve(`_dmarc.${org}`, 'TXT');
    const recs2 = pickDmarc(r2.answers.map((a) => a.data));
    if (recs2.length) { recs = recs2; result.inherited = true; result.queried = `_dmarc.${org}`; }
  }
  if (!recs.length) {
    result.grade = 'fail';
    result.findings.push({ level: 'fail', text: 'No DMARC record. Receivers get no instructions for mail that fails SPF and DKIM, and you get no reports. Gmail and Yahoo require one for bulk senders.', fix: `Start with a monitoring record at _dmarc.${domain}: v=DMARC1; p=none; rua=mailto:dmarc-reports@${domain}` });
    return result;
  }
  if (recs.length > 1) result.findings.push({ level: 'fail', text: `${recs.length} DMARC records found. Receivers ignore DMARC when there is more than one.`, fix: 'Delete all but one.' });
  result.record = recs[0];
  const parsed = parseDmarc(recs[0]);
  Object.assign(result, parsed);
  const t = parsed.tags;
  if (result.inherited) result.findings.push({ level: 'pass', text: `No record at _dmarc.${domain}, so the organisational domain's record (${result.queried}) applies${t.sp ? `, using its sp=${t.sp}` : ''}.` });
  parsed.errors.forEach((e) => result.findings.push({ level: 'fail', text: e }));
  parsed.warnings.forEach((w) => result.findings.push({ level: 'warn', text: w }));

  const effective = (result.inherited && t.sp ? t.sp : t.p || '').toLowerCase();
  result.policy = effective;
  if (effective === 'none') result.findings.push({ level: 'warn', text: 'The policy is p=none (monitoring only). Mail that fails DMARC is still delivered normally.', fix: 'Once the reports show your real senders passing, move to p=quarantine, then p=reject.' });
  else if (effective === 'quarantine') result.findings.push({ level: 'pass', text: 'The policy is p=quarantine. Failing mail goes to spam.' });
  else if (effective === 'reject') result.findings.push({ level: 'pass', text: 'The policy is p=reject, the strongest setting. Failing mail is refused.' });

  if (!result.inherited && t.sp && rank(t.sp) < rank(t.p)) result.findings.push({ level: 'warn', text: `Subdomains get a weaker policy (sp=${t.sp}) than the domain itself (p=${t.p}). Attackers can spoof any subdomain.`, fix: 'Remove sp= or set it to match p=.' });
  if (t.pct !== undefined && +t.pct < 100 && effective !== 'none') result.findings.push({ level: 'warn', text: `pct=${t.pct} applies the policy to only ${t.pct}% of failing mail.`, fix: 'Raise pct to 100 (or remove it) once you are confident.' });
  if (!parsed.rua.length) result.findings.push({ level: 'warn', text: 'No rua= address, so you get no aggregate reports and can\'t see who sends mail as you.', fix: `Add rua=mailto:dmarc-reports@${domain}` });
  if ((t.adkim || '').toLowerCase() === 's' || (t.aspf || '').toLowerCase() === 's') result.findings.push({ level: 'pass', text: 'Strict alignment is on, so the From domain must match exactly (subdomains don\'t count).' });

  // External report destinations need permission (RFC 7489 §7.1).
  // The permission is for the domain that published the record (the parent, when inherited).
  // A provider's wildcard record answers this exact name through DNS, so there is no separate * query.
  const owner = result.inherited ? org : domain;
  const myOrg = orgDomain(owner);
  result.external = [];
  const targets = [...new Set([...parsed.rua, ...parsed.ruf].filter((u) => u.valid && orgDomain(u.domain) !== myOrg).map((u) => u.domain))];
  if (targets.length > MAX_REPORT_DOMAINS) result.findings.push({ level: 'warn', text: `Reports go to ${targets.length} other domains; Signet checks the first ${MAX_REPORT_DOMAINS}. Most setups need one or two.` });
  for (const target of targets.slice(0, MAX_REPORT_DOMAINS)) {
    const name = `${owner}._report._dmarc.${target}`;
    const v = await resolve(name, 'TXT');
    const ok = v.answers.some((a) => /^v\s*=\s*DMARC1/i.test(a.data));
    const failed = v.status === 'ERROR' || v.status === 'SERVFAIL';
    result.external.push({ domain: target, record: name, authorised: ok, failed });
    if (failed) result.findings.push({ level: 'warn', text: `Couldn't check whether ${target} accepts reports for this domain.` });
    else if (ok) result.findings.push({ level: 'pass', text: `${target} has published permission to receive reports for ${owner}.` });
    else result.findings.push({ level: 'fail', text: `Reports go to ${target}, but it hasn't published permission at ${name}. Receivers will not send those reports.`, fix: `Ask the report provider to add TXT "v=DMARC1" at ${name}.` });
  }

  result.grade = result.findings.some((f) => f.level === 'fail') ? 'fail' : result.findings.some((f) => f.level === 'warn') ? 'warn' : 'pass';
  return result;
}

function rank(p) { return { none: 0, quarantine: 1, reject: 2 }[(p || '').toLowerCase()] ?? -1; }
