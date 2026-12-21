// MX, MTA-STS, TLS-RPT and BIMI DNS checks, plus the overall summary.

const grade = (f) => (f.some((x) => x.level === 'fail') ? 'fail' : f.some((x) => x.level === 'warn') ? 'warn' : 'pass');

export async function checkMx(domain, resolve) {
  const r = await resolve(domain, 'MX');
  const findings = [];
  const hosts = r.answers.map((a) => {
    const [pref, host] = a.data.trim().split(/\s+/);
    return { pref: Number(pref), host: (host || '').replace(/\.$/, '') };
  }).sort((a, b) => a.pref - b.pref);
  const nullMx = hosts.length === 1 && (hosts[0].host === '' || hosts[0].host === '.');
  if (r.status === 'ERROR') findings.push({ level: 'warn', text: 'The MX lookup failed.' });
  else if (r.status === 'NXDOMAIN') findings.push({ level: 'fail', text: 'This domain doesn\'t exist in DNS.' });
  else if (nullMx) findings.push({ level: 'pass', text: 'Null MX (RFC 7505): this domain says it never receives mail. Pair it with SPF -all and DMARC p=reject.' });
  else if (!hosts.length) findings.push({ level: 'warn', text: 'No MX records, so this domain can\'t receive mail (senders may fall back to its A record).' });
  else findings.push({ level: 'pass', text: `${hosts.length} mail server${hosts.length === 1 ? '' : 's'} listed.` });
  return { hosts, nullMx, findings, grade: r.status === 'ERROR' ? 'unknown' : grade(findings), dnssec: r.ad };
}

export async function checkMtaStsDns(domain, resolve) {
  const r = await resolve(`_mta-sts.${domain}`, 'TXT');
  const recs = r.answers.map((a) => a.data).filter((d) => /^v=STSv1/i.test(d.trim()));
  const findings = [];
  let id = null;
  if (!recs.length) findings.push({ level: 'info', text: 'No MTA-STS record. MTA-STS makes other servers insist on encrypted (TLS) delivery to you. Optional, but worth adding.' });
  else if (recs.length > 1) findings.push({ level: 'fail', text: 'More than one MTA-STS record; senders ignore them all.' });
  else {
    id = (recs[0].match(/id=([^;\s]+)/i) || [])[1] || null;
    if (!id) findings.push({ level: 'fail', text: 'The MTA-STS record has no id= value.' });
    else findings.push({ level: 'pass', text: `MTA-STS record found (id=${id}).` });
  }
  return { record: recs[0] || null, id, findings, grade: recs.length ? grade(findings) : 'info' };
}

export async function checkTlsRpt(domain, resolve) {
  const r = await resolve(`_smtp._tls.${domain}`, 'TXT');
  const recs = r.answers.map((a) => a.data).filter((d) => /^v=TLSRPTv1/i.test(d.trim()));
  const findings = [];
  if (!recs.length) findings.push({ level: 'info', text: 'No TLS-RPT record. TLS-RPT sends you reports when other servers can\'t deliver to you securely.' });
  else {
    const rua = (recs[0].match(/rua=([^;]+)/i) || [])[1];
    if (!rua) findings.push({ level: 'fail', text: 'The TLS-RPT record has no rua= address.' });
    else findings.push({ level: 'pass', text: `TLS reports go to ${rua.trim()}.` });
  }
  return { record: recs[0] || null, findings, grade: recs.length ? grade(findings) : 'info' };
}

export async function checkBimiDns(domain, resolve, selector = 'default') {
  const r = await resolve(`${selector}._bimi.${domain}`, 'TXT');
  const recs = r.answers.map((a) => a.data).filter((d) => /^v=BIMI1/i.test(d.trim()));
  const findings = [];
  let logo = null; let vmc = null;
  if (!recs.length) findings.push({ level: 'info', text: 'No BIMI record. BIMI shows your logo next to your mail in some inboxes; it needs DMARC at quarantine or reject.' });
  else {
    logo = (recs[0].match(/l=([^;]*)/i) || [])[1]?.trim() || null;
    vmc = (recs[0].match(/a=([^;]*)/i) || [])[1]?.trim() || null;
    if (logo && !/^https:\/\//i.test(logo)) findings.push({ level: 'fail', text: 'The BIMI logo (l=) must be an https:// link.' });
    else if (logo) findings.push({ level: 'pass', text: 'BIMI record found with a logo link.' });
    else findings.push({ level: 'warn', text: 'The BIMI record has no logo (l=).' });
    if (!vmc) findings.push({ level: 'info', text: 'No certificate (a=). Gmail and Apple Mail only show BIMI logos with a VMC or CMC certificate.' });
  }
  return { record: recs[0] || null, logo, vmc, findings, grade: recs.length ? grade(findings) : 'info' };
}

/** Overall letter grade from the three main checks. */
export function overall({ spf, dmarc, dkim }) {
  let score = 0;
  const pts = { pass: 1, warn: 0.5, fail: 0, unknown: 0.5 };
  score += 30 * (pts[spf?.grade] ?? 0);
  score += 30 * (pts[dkim?.grade] ?? 0);
  // DMARC policy strength matters most.
  if (dmarc?.record) {
    const p = dmarc.policy;
    const base = p === 'reject' ? 40 : p === 'quarantine' ? 34 : 20;
    score += dmarc.grade === 'fail' ? Math.min(base, 10) : base - (dmarc.grade === 'warn' && p !== 'none' ? 4 : 0);
  }
  score = Math.round(score);
  const letter = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 60 ? 'C' : score >= 40 ? 'D' : 'F';
  return { score, letter };
}
