// Optional Cloudflare Worker for the checks a browser page can't do alone.
// It stores nothing, logs nothing on purpose, and only fetches URLs it builds
// itself from a domain name, so it can't be used as an open proxy.
//
//   GET /mta-sts?domain=example.com   fetch + parse https://mta-sts.<domain>/.well-known/mta-sts.txt
//   GET /bimi?domain=example.com[&selector=default]   look up BIMI, fetch the SVG logo, check it
//   GET /dns?name=...&type=TXT        DNS JSON fallback (TXT, MX, A, AAAA, CNAME only)
//
// Not possible here: SMTP / STARTTLS checks. Cloudflare Workers can't open
// outbound connections on port 25.

const DOH = 'https://cloudflare-dns.com/dns-query';
const ALLOWED_TYPES = new Set(['TXT', 'MX', 'A', 'AAAA', 'CNAME']);
const MAX_POLICY_BYTES = 64 * 1024;
const MAX_SVG_BYTES = 32 * 1024;
const TIMEOUT_MS = 8000;
const MAX_LOGO_REDIRECTS = 3;

export function isValidDomain(name) {
  const d = String(name || '').trim().replace(/\.$/, '').toLowerCase();
  if (d.length < 1 || d.length > 253 || !d.includes('.')) return false;
  return d.split('.').every((l) => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?$/.test(l));
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = String(env?.ALLOWED_ORIGINS || '*').split(',').map((s) => s.trim()).filter(Boolean);
  const allow = allowed.includes('*') ? '*' : allowed.includes(origin) ? origin : allowed[0] || 'null';
  return { 'Access-Control-Allow-Origin': allow, 'Access-Control-Allow-Methods': 'GET, OPTIONS', 'Access-Control-Max-Age': '86400', Vary: 'Origin', 'X-Content-Type-Options': 'nosniff' };
}

function json(body, status, cors) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...cors } });
}

async function readLimited(res, max, signal) {
  const reader = res.body?.getReader();
  if (!reader) return { text: '', truncated: false };
  const stop = () => reader.cancel().catch(() => {});
  signal?.addEventListener('abort', stop);
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (signal?.aborted) { const e = new Error('Timed out.'); e.name = 'AbortError'; throw e; }
    if (done) break;
    size += value.byteLength;
    if (size > max) { await reader.cancel(); return { text: null, truncated: true }; }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let o = 0; for (const c of chunks) { all.set(c, o); o += c.byteLength; }
  return { text: new TextDecoder().decode(all), truncated: false };
}

// One deadline for the whole exchange, body included: a server that sends headers quickly and
// then trickles the body is cut off at TIMEOUT_MS too.
async function withDeadline(fetchImpl, work) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try { return await work((url, init = {}) => fetchImpl(url, { ...init, signal: ctrl.signal }), ctrl.signal); } finally { clearTimeout(t); }
}

/** Decode a DNS presentation-format TXT string: \" and \\ escapes and \DDD decimal bytes. */
export function unescapeTxt(s) {
  return s.replace(/\\(\d{3}|.)/g, (_, g) => (g.length === 3 ? String.fromCharCode(Number(g)) : g));
}

/**
 * Is this a URL the Worker may fetch for a BIMI logo? https only, on a DNS name (no IP
 * literals, no localhost), on the default port, with no user:password part.
 */
export function isFetchableLogoUrl(raw) {
  let u;
  try { u = new URL(raw); } catch { return false; }
  if (u.protocol !== 'https:' || u.port || u.username || u.password) return false;
  const host = u.hostname.toLowerCase();
  if (host.startsWith('[') || /^[\d.]+$/.test(host) || /^0x/i.test(host.split('.')[0])) return false;
  return isValidDomain(host) && !/(^|\.)(localhost|local|internal|arpa)$/.test(host);
}

export async function dohTxt(name, fetchImpl = fetch) {
  const j = await withDeadline(fetchImpl, async (f) => {
    const res = await f(`${DOH}?name=${encodeURIComponent(name)}&type=TXT`, { headers: { accept: 'application/dns-json' } });
    if (!res.ok) throw new Error(`DNS answered HTTP ${res.status}`);
    return res.json();
  });
  return (j.Answer || []).filter((a) => a.type === 16).map((a) => {
    const s = String(a.data);
    const parts = s.match(/"((?:[^"\\]|\\.)*)"/g);
    return parts ? parts.map((p) => unescapeTxt(p.slice(1, -1))).join('') : s;
  });
}

export function parseMtaStsPolicy(text) {
  const fields = {}; const mx = []; const errors = [];
  for (const line of text.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const i = line.indexOf(':');
    if (i < 1) { errors.push(`Line "${line.slice(0, 60)}" isn't key: value.`); continue; }
    const k = line.slice(0, i).trim().toLowerCase();
    const v = line.slice(i + 1).trim();
    if (k === 'mx') mx.push(v); else fields[k] = v;
  }
  if (fields.version !== 'STSv1') errors.push('version must be STSv1.');
  if (!['enforce', 'testing', 'none'].includes(fields.mode)) errors.push('mode must be enforce, testing or none.');
  if (!/^\d+$/.test(fields.max_age || '')) errors.push('max_age must be a number of seconds.');
  if (fields.mode !== 'none' && !mx.length) errors.push('No mx: lines.');
  return { version: fields.version || null, mode: fields.mode || null, maxAge: fields.max_age ? Number(fields.max_age) : null, mx, errors };
}

export async function mtaSts(domain, fetchImpl = fetch) {
  const url = `https://mta-sts.${domain}/.well-known/mta-sts.txt`;
  let res; let body;
  try {
    const early = await withDeadline(fetchImpl, async (f, signal) => {
      res = await f(url, { redirect: 'manual', headers: { 'user-agent': 'Signet (+https://github.com/ry-ops/signet)' } });
      if (res.status >= 300 && res.status < 400) return { url, ok: false, status: res.status, error: 'The policy URL redirects. RFC 8461 says senders must not follow redirects.' };
      if (res.status !== 200) return { url, ok: false, status: res.status, error: `HTTP ${res.status}.` };
      body = await readLimited(res, MAX_POLICY_BYTES, signal);
      return null;
    });
    if (early) return early;
  } catch (e) { return { url, ok: false, error: e.name === 'AbortError' ? 'Timed out.' : 'Could not connect over HTTPS (DNS, TLS certificate or network error).' }; }
  const ct = res.headers.get('content-type') || '';
  if (body.truncated) return { url, ok: false, error: 'Policy file is larger than 64 KB.' };
  const policy = parseMtaStsPolicy(body.text);
  const warnings = [];
  if (!/^text\/plain/i.test(ct)) warnings.push(`Content-Type is "${ct || 'missing'}"; RFC 8461 asks for text/plain.`);
  return { url, ok: policy.errors.length === 0, status: 200, policy, warnings, text: body.text };
}

// Linear scan of the root <svg> tag's attribute names (no backtracking regex:
// the logo is untrusted input).
export function rootHasXY(svg) {
  const start = svg.search(/<svg[\s>]/i);
  if (start < 0) return false;
  const end = svg.indexOf('>', start);
  const tag = svg.slice(start + 4, end < 0 ? svg.length : end).replace(/"[^"]*"|'[^']*'/g, ' "" ');
  const tokens = tag.replace(/=/g, ' = ').split(/\s+/);
  for (let i = 0; i < tokens.length - 1; i++) if (/^[xy]$/i.test(tokens[i]) && tokens[i + 1] === '=') return true;
  return false;
}

export function checkSvg(svg) {
  const checks = [];
  const add = (ok, text) => checks.push({ ok, text });
  add(/<svg[\s>]/i.test(svg), 'Is an SVG file.');
  add(/baseProfile\s*=\s*["']tiny-ps["']/i.test(svg), 'Uses the SVG Tiny Portable/Secure profile (baseProfile="tiny-ps").');
  add(/version\s*=\s*["']1\.2["']/i.test(svg), 'Declares version="1.2".');
  add(/<title[\s>]/i.test(svg), 'Has a <title> element.');
  add(!/<script[\s>]/i.test(svg), 'Contains no scripts.');
  add(!rootHasXY(svg), 'Root <svg> has no x= or y= attributes.');
  add(!/(xlink:)?href\s*=\s*["']https?:/i.test(svg), 'Links to no outside files.');
  const vb = (svg.match(/viewBox\s*=\s*["']([^"']+)["']/i) || [])[1];
  if (vb) { const [, , w, h] = vb.trim().split(/[\s,]+/).map(Number); add(w > 0 && Math.abs(w - h) < 0.01, 'Square viewBox.'); }
  else add(false, 'Has a viewBox.');
  return checks;
}

export async function bimi(domain, selector, fetchImpl = fetch) {
  const txts = await dohTxt(`${selector}._bimi.${domain}`, fetchImpl);
  const rec = txts.find((t) => /^v=BIMI1/i.test(t.trim()));
  if (!rec) return { ok: false, error: 'No BIMI record.' };
  const logo = (rec.match(/l=([^;]*)/i) || [])[1]?.trim();
  if (!logo) return { ok: false, record: rec, error: 'No logo link (l=).' };
  try { new URL(logo); } catch { return { ok: false, record: rec, error: 'The logo link isn\'t a valid URL.' }; }
  if (!/^https:/i.test(logo)) return { ok: false, record: rec, error: 'The logo link must use https.' };
  if (!isFetchableLogoUrl(logo)) return { ok: false, record: rec, logo, error: 'The logo link must be an https address on a domain name, without a port or an IP address.' };
  // Redirects are followed by hand, so every hop gets the same checks as the first URL.
  let out;
  try {
    out = await withDeadline(fetchImpl, async (f, signal) => {
      let next = logo;
      for (let hop = 0; hop <= MAX_LOGO_REDIRECTS; hop++) {
        const res = await f(next, { redirect: 'manual' });
        if (res.status >= 300 && res.status < 400) {
          const loc = res.headers.get('location');
          let to = null;
          try { to = loc ? new URL(loc, next).toString() : null; } catch { /* bad Location */ }
          if (!to || !isFetchableLogoUrl(to)) return { error: 'The logo link redirects somewhere Signet won\'t follow.' };
          next = to; continue;
        }
        if (res.status !== 200) return { error: `Logo download answered HTTP ${res.status}.` };
        const ct = (res.headers.get('content-type') || '').toLowerCase();
        return { ct, body: await readLimited(res, MAX_SVG_BYTES, signal) };
      }
      return { error: `The logo link redirects more than ${MAX_LOGO_REDIRECTS} times.` };
    });
  } catch { return { ok: false, record: rec, logo, error: 'Could not download the logo.' }; }
  if (out.error) return { ok: false, record: rec, logo, error: out.error };
  const body = out.body;
  if (body.truncated) return { ok: false, record: rec, logo, error: 'Logo is larger than 32 KB (the BIMI limit).' };
  if (!/<svg[\s>]/i.test(body.text)) return { ok: false, record: rec, logo, error: 'The logo isn\'t an SVG file.' };
  const checks = checkSvg(body.text);
  checks.push({ ok: out.ct.includes('image/svg+xml'), text: `Served as image/svg+xml${out.ct.includes('image/svg+xml') ? '' : ` (it is served as "${out.ct || 'nothing'}")`}.` });
  return { ok: checks.every((c) => c.ok), record: rec, logo, bytes: new TextEncoder().encode(body.text).byteLength, checks, svg: body.text };
}

export default {
  async fetch(request, env, ctx, fetchImpl = fetch) {
    const cors = corsHeaders(request, env);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: cors });
    if (request.method !== 'GET') return json({ error: 'Only GET is supported.' }, 405, cors);
    const url = new URL(request.url);
    const p = url.searchParams;
    try {
      if (url.pathname === '/mta-sts') {
        const d = String(p.get('domain') || '').trim().toLowerCase().replace(/\.$/, '');
        if (!isValidDomain(d)) return json({ error: 'Give a valid domain.' }, 400, cors);
        return json(await mtaSts(d, fetchImpl), 200, cors);
      }
      if (url.pathname === '/bimi') {
        const d = String(p.get('domain') || '').trim().toLowerCase().replace(/\.$/, '');
        const sel = String(p.get('selector') || 'default').trim().toLowerCase();
        if (!isValidDomain(d) || !/^[a-z0-9_-]{1,63}$/.test(sel)) return json({ error: 'Give a valid domain and selector.' }, 400, cors);
        return json(await bimi(d, sel, fetchImpl), 200, cors);
      }
      if (url.pathname === '/dns') {
        const name = String(p.get('name') || '').trim().toLowerCase().replace(/\.$/, '');
        const type = String(p.get('type') || 'TXT').trim().toUpperCase();
        if (!isValidDomain(name) || !ALLOWED_TYPES.has(type)) return json({ error: 'Give a valid name and one of TXT, MX, A, AAAA, CNAME.' }, 400, cors);
        const { res, text } = await withDeadline(fetchImpl, async (f) => {
          const r = await f(`${DOH}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' } });
          return { res: r, text: await r.text() };
        });
        return new Response(text, { status: res.status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...cors } });
      }
      if (url.pathname === '/' || url.pathname === '/health') return json({ ok: true, endpoints: ['/mta-sts', '/bimi', '/dns'] }, 200, cors);
      return json({ error: 'Not found.' }, 404, cors);
    } catch (e) {
      return json({ error: 'The check failed.' }, 502, cors);
    }
  },
};
