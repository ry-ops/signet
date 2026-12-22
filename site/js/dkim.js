// DKIM (RFC 6376 / 8463). A DKIM key lives at <selector>._domainkey.<domain>.
// Selectors can't be listed from DNS, so we check the ones a person enters
// plus a list of selectors that common mail providers use.

export const COMMON_SELECTORS = [
  'default', 'dkim', 'mail', 'smtp', 'email', 'key1', 'key2',
  'selector1', 'selector2',               // Microsoft 365
  'google',                               // Google Workspace
  'k1', 'k2', 'k3',                       // Mailchimp / Mandrill
  'mandrill', 'mte1', 'mte2',             // Mandrill / Mailgun-style
  's1', 's2',                             // SendGrid
  'smtpapi', 'mx', 'mxvault',
  'pm', 'pm-bounces',                     // Postmark
  'fm1', 'fm2', 'fm3',                    // Fastmail
  'protonmail', 'protonmail2', 'protonmail3',
  'zoho', 'zmail',                        // Zoho
  'sig1',                                 // iCloud custom domains
  'cm',                                   // Campaign Monitor
  'everlytickey1', 'everlytickey2',
  'hs1', 'hs2',                           // HubSpot
  'turbo-smtp', 'dk', 'mesmtp',
];

export function parseSelectors(input) {
  return [...new Set(String(input || '').split(/[\s,;]+/).map((s) => s.trim().toLowerCase().replace(/\._domainkey.*$/, '')).filter((s) => /^[a-z0-9_.-]{1,63}$/.test(s)))];
}

export function parseDkim(record) {
  const tags = {};
  for (const raw of record.split(';')) {
    const part = raw.trim();
    const eq = part.indexOf('=');
    if (eq < 1) continue;
    tags[part.slice(0, eq).trim().toLowerCase()] = part.slice(eq + 1).trim();
  }
  return tags;
}

function b64ToBytes(b64) {
  const clean = b64.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) return null;
  if (typeof atob === 'function') {
    let bin;
    try { bin = atob(clean); } catch { return null; }
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(clean, 'base64'));
}

// Minimal DER reader: enough to find the RSA modulus in SubjectPublicKeyInfo
// (or a bare RSAPublicKey, which some old records publish).
function readTlv(b, off) {
  const tag = b[off];
  let len = b[off + 1];
  let hdr = 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n < 1 || n > 4) throw new Error('bad length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[off + 2 + i];
    hdr = 2 + n;
  }
  if (off + hdr + len > b.length) throw new Error('truncated');
  return { tag, start: off + hdr, end: off + hdr + len, next: off + hdr + len };
}

function children(b, tlv) {
  const out = [];
  let o = tlv.start;
  while (o < tlv.end) { const c = readTlv(b, o); out.push(c); o = c.next; }
  return out;
}

function intBits(b, tlv) {
  let s = tlv.start;
  while (s < tlv.end && b[s] === 0) s++;
  if (s >= tlv.end) return 0;
  return (tlv.end - s - 1) * 8 + (32 - Math.clz32(b[s]));
}

export function rsaKeyBits(bytes) {
  try {
    const top = readTlv(bytes, 0);
    if (top.tag !== 0x30) return null;
    const kids = children(bytes, top);
    // SubjectPublicKeyInfo: SEQ { SEQ algId, BIT STRING { RSAPublicKey } }
    if (kids.length === 2 && kids[0].tag === 0x30 && kids[1].tag === 0x03) {
      const inner = bytes.subarray(kids[1].start + 1, kids[1].end); // skip unused-bits byte
      return rsaKeyBits(inner);
    }
    // RSAPublicKey: SEQ { INTEGER n, INTEGER e }
    if (kids.length === 2 && kids[0].tag === 0x02) return intBits(bytes, kids[0]);
    return null;
  } catch { return null; }
}

/** Assess one DKIM record text. */
export function assessKey(record) {
  const tags = parseDkim(record);
  const findings = [];
  const k = (tags.k || 'rsa').toLowerCase();
  const info = { tags, keyType: k, bits: null, revoked: false, testing: false };
  if (tags.v && tags.v !== 'DKIM1') findings.push({ level: 'fail', text: `v=${tags.v} should be DKIM1.` });
  if (!('p' in tags)) { findings.push({ level: 'fail', text: 'The record has no p= (public key) tag.' }); return { ...info, findings, grade: 'fail' }; }
  if (tags.p === '') { info.revoked = true; findings.push({ level: 'warn', text: 'The key is empty (p=), which means it has been revoked.' }); return { ...info, findings, grade: 'warn' }; }
  const bytes = b64ToBytes(tags.p);
  if (!bytes) { findings.push({ level: 'fail', text: 'The public key isn\'t valid base64.' }); return { ...info, findings, grade: 'fail' }; }
  if (k === 'ed25519') {
    info.bits = bytes.length * 8;
    if (bytes.length !== 32) findings.push({ level: 'fail', text: `An Ed25519 key should be 32 bytes; this one is ${bytes.length}.` });
    else findings.push({ level: 'pass', text: 'Ed25519 key (RFC 8463). Not every receiver supports these yet, so pair it with an RSA key.' });
  } else if (k === 'rsa') {
    const bits = rsaKeyBits(bytes);
    info.bits = bits;
    if (!bits) findings.push({ level: 'fail', text: 'Couldn\'t read an RSA key from p=.' });
    else if (bits < 1024) findings.push({ level: 'fail', text: `RSA key is ${bits} bits. Receivers reject keys under 1024 bits.`, fix: 'Generate a new 2048-bit key with your mail provider.' });
    else if (bits < 2048) findings.push({ level: 'warn', text: `RSA key is ${bits} bits. That still works but is considered weak.`, fix: 'Rotate to a 2048-bit key.' });
    else findings.push({ level: 'pass', text: `RSA key is ${bits} bits.` });
  } else findings.push({ level: 'fail', text: `Unknown key type k=${k}.` });
  if (tags.t && tags.t.split(':').map((x) => x.trim()).includes('y')) { info.testing = true; findings.push({ level: 'warn', text: 't=y marks this key as in testing mode; receivers may treat signatures as unsigned.', fix: 'Remove t=y once signing works.' }); }
  if (tags.h && !tags.h.split(':').some((x) => x.trim().toLowerCase() === 'sha256')) findings.push({ level: 'warn', text: `h=${tags.h} doesn't allow sha256.` });
  const grade = findings.some((f) => f.level === 'fail') ? 'fail' : findings.some((f) => f.level === 'warn') ? 'warn' : 'pass';
  return { ...info, findings, grade };
}

/**
 * Check DKIM selectors. `selectors` are the ones the person typed; when
 * `scan` is true the common list is tried too.
 */
export async function checkDkim(domain, resolve, { selectors = [], scan = true, concurrency = 6 } = {}) {
  const list = [...new Set([...selectors, ...(scan ? COMMON_SELECTORS : [])])];
  const result = { domain, tried: list.length, found: [], missingTyped: [], findings: [] };

  // RFC 8020 hint: NXDOMAIN at _domainkey.<domain> means nothing exists below it.
  const base = await resolve(`_domainkey.${domain}`, 'TXT');
  result.baseNx = base.status === 'NXDOMAIN';

  let i = 0;
  const errors = [];
  async function worker() {
    while (i < list.length) {
      const sel = list[i++];
      const name = `${sel}._domainkey.${domain}`;
      const r = await resolve(name, 'TXT');
      if (r.status === 'ERROR') { errors.push(sel); continue; }
      const recs = r.answers.map((a) => a.data).filter((d) => /(^|;)\s*(v=DKIM1|k=|p=)/i.test(d));
      if (recs.length) result.found.push({ selector: sel, name, cname: r.cnames?.[0] || null, record: recs.join(''), typed: selectors.includes(sel), ...assessKey(recs[0]), multiple: recs.length > 1 });
      else if (selectors.includes(sel)) result.missingTyped.push(sel);
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, list.length) }, worker));
  result.found.sort((a, b) => list.indexOf(a.selector) - list.indexOf(b.selector));

  for (const s of result.missingTyped) result.findings.push({ level: 'fail', text: `No DKIM key at ${s}._domainkey.${domain}.`, fix: 'Check the selector name in a message header (DKIM-Signature: s=...) or in your mail provider\'s settings.' });
  if (errors.length) result.findings.push({ level: 'warn', text: `${errors.length} selector lookup${errors.length === 1 ? '' : 's'} failed and were skipped.` });
  if (!result.found.length) {
    result.grade = selectors.length ? 'fail' : 'unknown';
    result.findings.push({ level: selectors.length ? 'fail' : 'warn', text: selectors.length ? 'No DKIM key found for the selectors you entered or the common ones.' : `No DKIM key found at ${list.length} common selectors. That doesn't prove there is none: DKIM selectors can be any name.`, fix: 'Open a message sent from this domain, find the DKIM-Signature header, and enter its s= value as the selector.' });
    if (result.baseNx) result.findings.push({ level: 'warn', text: `_domainkey.${domain} doesn't exist in DNS at all, which usually means this domain has no DKIM keys published.` });
  } else {
    result.grade = result.found.some((f) => f.grade === 'pass') ? (result.missingTyped.length ? 'warn' : 'pass') : result.found.some((f) => f.grade === 'warn') ? 'warn' : 'fail';
    result.findings.unshift({ level: 'pass', text: `Found ${result.found.length} DKIM key${result.found.length === 1 ? '' : 's'}: ${result.found.map((f) => f.selector).join(', ')}.` });
  }
  return result;
}
