// SPF (RFC 7208): find the record, walk every include/redirect, count DNS
// lookups against the 10-lookup limit and void lookups against the 2 limit.

const LOOKUP_MECHS = new Set(['include', 'a', 'mx', 'ptr', 'exists']);
const ALL_MECHS = new Set(['all', 'include', 'a', 'mx', 'ptr', 'ip4', 'ip6', 'exists']);
export const LOOKUP_LIMIT = 10;
export const VOID_LIMIT = 2;
const MAX_DEPTH = 12;

export function pickSpf(txts) {
  return txts.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
}

export function isIPv4(s) {
  const p = s.split('.');
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && +x <= 255);
}

export function isIPv6(s) {
  if (!/^[0-9a-f:.]+$/i.test(s) || !s.includes(':')) return false;
  const dbl = s.split('::');
  if (dbl.length > 2) return false;
  const parts = s.replace('::', ':x:').split(':').filter((x) => x !== '');
  let groups = 0;
  for (const p of parts) {
    if (p === 'x') continue;
    if (p.includes('.')) { if (!isIPv4(p)) return false; groups += 2; continue; }
    if (!/^[0-9a-f]{1,4}$/i.test(p)) return false;
    groups++;
  }
  return dbl.length === 2 ? groups < 8 : groups === 8;
}

/** Parse one SPF record into terms. Pure, no DNS. */
export function parseSpf(record) {
  const errors = [];
  const terms = [];
  const tokens = record.trim().split(/\s+/).slice(1); // drop v=spf1
  const seenMods = new Set();
  for (const raw of tokens) {
    const mod = raw.match(/^([a-z][a-z0-9_.-]*)=(.*)$/i);
    if (mod) {
      const name = mod[1].toLowerCase();
      if ((name === 'redirect' || name === 'exp') && seenMods.has(name)) errors.push(`The ${name}= modifier appears more than once.`);
      seenMods.add(name);
      terms.push({ raw, kind: 'modifier', name, value: mod[2] });
      continue;
    }
    const m = raw.match(/^([+\-~?]?)([a-z0-9]+)(?::([^/]*))?((?:\/\d+)?(?:\/\/\d+)?)$/i);
    if (!m) { errors.push(`"${raw}" isn't a valid SPF term.`); terms.push({ raw, kind: 'invalid' }); continue; }
    const qualifier = m[1] || '+';
    const mechanism = m[2].toLowerCase();
    const value = m[3];
    const cidr = m[4] || '';
    const t = { raw, kind: 'mechanism', qualifier, mechanism, value, cidr };
    if (!ALL_MECHS.has(mechanism)) errors.push(`"${mechanism}" isn't an SPF mechanism.`);
    if (mechanism === 'ip4') {
      if (!value || !isIPv4(value)) errors.push(`"${raw}" doesn't hold a valid IPv4 address.`);
      const c = cidr.match(/^\/(\d+)$/); if (cidr && (!c || +c[1] > 32)) errors.push(`"${raw}" has a bad IPv4 prefix length.`);
    }
    if (mechanism === 'ip6') {
      if (!value || !isIPv6(value)) errors.push(`"${raw}" doesn't hold a valid IPv6 address.`);
      const c = cidr.match(/^\/(\d+)$/); if (cidr && (!c || +c[1] > 128)) errors.push(`"${raw}" has a bad IPv6 prefix length.`);
    }
    if ((mechanism === 'include' || mechanism === 'exists') && !value) errors.push(`"${raw}" needs a domain after the colon.`);
    if (mechanism === 'all' && (value !== undefined || cidr)) errors.push(`"${raw}": all takes no value.`);
    terms.push(t);
  }
  return { terms, errors };
}

const PAST_LIMIT = 'Not followed: SPF is already past 10 lookups here, so receivers stop with a permanent error.';
const hasMacro = (s) => typeof s === 'string' && s.includes('%');

/**
 * Walk an SPF policy.
 * @param {string} domain
 * @param {(name:string,type:string)=>Promise<{status:string,answers:{data:string}[]}>} resolve
 */
export async function checkSpf(domain, resolve) {
  const state = { lookups: 0, voids: 0, errors: [], warnings: [], ip4: [], ip6: [], dnsFailures: [] };

  async function voidCheck(name, types) {
    let any = false; let failed = false;
    for (const t of types) {
      const r = await resolve(name, t);
      if (r.status === 'ERROR' || r.status === 'SERVFAIL') failed = true;
      if (r.answers.length) any = true;
    }
    if (failed) state.dnsFailures.push(name);
    if (!any && !failed) state.voids++;
    return any;
  }

  async function walk(name, depth, path, via) {
    const node = { domain: name, via, record: null, terms: [], status: 'ok', notes: [] };
    if (depth > MAX_DEPTH) { node.status = 'error'; node.notes.push('Too many nested includes.'); state.errors.push(`Includes nest too deep under ${name}.`); return node; }
    if (path.includes(name)) { node.status = 'error'; node.notes.push('This include loops back to a domain already being checked.'); state.errors.push(`SPF include loop at ${name}.`); return node; }

    const r = await resolve(name, 'TXT');
    if (r.status === 'ERROR' || r.status === 'SERVFAIL') {
      node.status = 'dnsfail'; node.notes.push(`DNS lookup failed (${r.error || r.status}).`);
      state.dnsFailures.push(name); return node;
    }
    const spfs = pickSpf(r.answers.map((a) => a.data));
    if (spfs.length === 0) {
      node.status = 'none';
      if (via) { state.voids += r.answers.length === 0 ? 1 : 0; state.errors.push(`${name} is used in ${via === 'include' ? 'an include' : 'a redirect'} but has no SPF record, which makes the whole SPF check fail (permerror).`); }
      return node;
    }
    if (spfs.length > 1) {
      node.status = 'error';
      node.notes.push(`${spfs.length} SPF records found; there must be exactly one.`);
      state.errors.push(`${name} has ${spfs.length} SPF records. Receivers treat that as a permanent error. Merge them into one.`);
    }
    node.record = spfs[0];
    if (node.record.length > 450) state.warnings.push(`The SPF record at ${name} is ${node.record.length} characters long, which can push DNS answers over 512 bytes.`);
    const parsed = parseSpf(node.record);
    parsed.errors.forEach((e) => state.errors.push(`${name}: ${e}`));

    let hasAll = false;
    let redirect = null;
    for (const t of parsed.terms) {
      const term = { ...t, counts: false, child: null, note: '' };
      node.terms.push(term);
      if (t.kind === 'modifier') {
        if (t.name === 'redirect') redirect = term;
        continue;
      }
      if (t.kind !== 'mechanism') continue;
      if (t.mechanism === 'all') { hasAll = true; continue; }
      if (t.mechanism === 'ip4') { state.ip4.push(t.value + (t.cidr || '')); continue; }
      if (t.mechanism === 'ip6') { state.ip6.push(t.value + (t.cidr || '')); continue; }
      if (LOOKUP_MECHS.has(t.mechanism)) { state.lookups++; term.counts = true; }
      // Past the limit receivers stop with a permerror, so stop expanding too. This also keeps
      // a hostile record (includes that fan out to more includes) from growing without bound.
      if (term.counts && state.lookups > LOOKUP_LIMIT) { term.note = PAST_LIMIT; state.stopped = true; continue; }
      const target = t.value || name;
      if (hasMacro(target)) { term.note = 'Uses SPF macros, so it depends on the sender and can\'t be expanded here.'; continue; }
      if (t.mechanism === 'include') {
        term.child = await walk(target.toLowerCase(), depth + 1, [...path, name], 'include');
      } else if (t.mechanism === 'a') {
        const ok = await voidCheck(target, ['A', 'AAAA']);
        if (!ok) term.note = 'No A or AAAA records here (a "void" lookup).';
      } else if (t.mechanism === 'mx') {
        const mx = await resolve(target, 'MX');
        if (mx.status === 'ERROR' || mx.status === 'SERVFAIL') { state.dnsFailures.push(target); term.note = 'The MX lookup failed.'; }
        else if (!mx.answers.length) { state.voids++; term.note = 'No MX records here (a "void" lookup).'; }
        else if (mx.answers.length > 10) { state.errors.push(`${target} has ${mx.answers.length} MX hosts; SPF allows at most 10 for an mx mechanism.`); }
        else term.note = `${mx.answers.length} MX host${mx.answers.length === 1 ? '' : 's'}.`;
      } else if (t.mechanism === 'ptr') {
        term.note = 'ptr is slow and deprecated (RFC 7208 §5.5). Replace it with ip4/ip6 or include.';
        state.warnings.push(`${name} uses the ptr mechanism, which RFC 7208 says not to use. Some receivers ignore it.`);
      } else if (t.mechanism === 'exists') {
        const ok = await voidCheck(target, ['A']);
        if (!ok) term.note = 'No A record here (a "void" lookup).';
      }
    }
    if (redirect) {
      if (hasAll) { redirect.note = 'Ignored, because this record already ends with an all mechanism.'; }
      else {
        state.lookups++; redirect.counts = true;
        if (state.lookups > LOOKUP_LIMIT) { redirect.note = PAST_LIMIT; state.stopped = true; }
        else if (hasMacro(redirect.value)) redirect.note = 'Uses SPF macros; can\'t be expanded here.';
        else redirect.child = await walk(redirect.value.toLowerCase(), depth + 1, [...path, name], 'redirect');
      }
    }
    node.hasAll = hasAll;
    node.allTerm = node.terms.find((t) => t.mechanism === 'all') || null;
    return node;
  }

  const root = await walk(domain, 0, [], null);
  const result = { domain, root, stopped: !!state.stopped, lookups: state.lookups, voids: state.voids, errors: state.errors, warnings: state.warnings, ip4: state.ip4, ip6: state.ip6, dnsFailures: state.dnsFailures };

  // Grade
  const findings = [];
  if (root.status === 'dnsfail') {
    result.grade = 'unknown';
    findings.push({ level: 'warn', text: 'The DNS lookup for this domain failed, so SPF could not be checked.' });
  } else if (root.status === 'none') {
    result.grade = 'fail';
    findings.push({ level: 'fail', text: 'No SPF record. Anyone can claim to send mail from this domain as far as SPF is concerned.', fix: `Publish a TXT record at ${domain} that lists who sends your mail, ending in ~all or -all.` });
  } else {
    if (state.lookups > LOOKUP_LIMIT) findings.push({ level: 'fail', text: `SPF needs ${state.stopped ? 'at least ' : ''}${state.lookups} DNS lookups. The limit is ${LOOKUP_LIMIT}, so receivers return a permanent error and SPF fails for every message.`, fix: 'Remove includes you no longer use, or replace some includes with the ip4/ip6 ranges they publish ("flattening"), and keep those up to date.' });
    else if (state.lookups >= 8) findings.push({ level: 'warn', text: `SPF uses ${state.lookups} of ${LOOKUP_LIMIT} DNS lookups. One more provider could push it over.` });
    else findings.push({ level: 'pass', text: `SPF uses ${state.lookups} of ${LOOKUP_LIMIT} DNS lookups.` });
    if (state.voids > VOID_LIMIT) findings.push({ level: 'fail', text: `${state.voids} lookups return nothing ("void" lookups). Receivers may fail SPF after ${VOID_LIMIT}.`, fix: 'Remove mechanisms that point at names with no records.' });
    else if (state.voids > 0) findings.push({ level: 'warn', text: `${state.voids} lookup${state.voids === 1 ? '' : 's'} return nothing. Up to ${VOID_LIMIT} is allowed, but each one is dead weight.` });
    state.errors.forEach((e) => findings.push({ level: 'fail', text: e }));
    state.warnings.forEach((w) => findings.push({ level: 'warn', text: w }));
    const finalAll = effectiveAll(root);
    result.all = finalAll;
    if (finalAll === '+') findings.push({ level: 'fail', text: 'The record ends in +all, which lets every server on the internet pass SPF for this domain.', fix: 'Change +all to ~all or -all.' });
    else if (finalAll === '?') findings.push({ level: 'warn', text: 'The record ends in ?all (neutral), which gives receivers nothing to act on.', fix: 'Use ~all while testing, then -all.' });
    else if (finalAll === null) findings.push({ level: 'warn', text: 'The record has no all mechanism and no redirect, so mail from other servers gets a neutral result.', fix: 'End the record with ~all or -all.' });
    else if (finalAll === '~') findings.push({ level: 'pass', text: 'Ends in ~all (softfail). With DMARC at quarantine or reject this is the usual choice.' });
    else if (finalAll === '-') findings.push({ level: 'pass', text: 'Ends in -all (fail), the strictest setting.' });
    if (state.dnsFailures.length) findings.push({ level: 'warn', text: `Some lookups failed and were skipped: ${[...new Set(state.dnsFailures)].join(', ')}. The counts may be low.` });
    result.grade = findings.some((f) => f.level === 'fail') ? 'fail' : findings.some((f) => f.level === 'warn') ? 'warn' : 'pass';
  }
  result.findings = findings;
  return result;
}

/** The all qualifier that actually ends evaluation, following redirect. */
export function effectiveAll(node) {
  if (!node || !node.record) return null;
  if (node.allTerm) return node.allTerm.qualifier;
  const red = node.terms.find((t) => t.kind === 'modifier' && t.name === 'redirect');
  if (red && red.child) return effectiveAll(red.child);
  return null;
}
