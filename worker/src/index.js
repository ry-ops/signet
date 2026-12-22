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

export function isValidDomain(name) {
  const d = String(name || '').trim().replace(/\.$/, '').toLowerCase();
  if (d.length < 1 || d.length > 253 || !d.includes('.')) return false;
  return d.split('.').every((l) => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?$/.test(l));
}

function corsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = String(env?.ALLOWED_ORIGINS || '*').split(',').map((s) => s.trim()).filter(Boolean);
  const allow = allowed.includes('*') ? '*' : allowed.includes(origin) ? origin : allowed[0] || 'null';
  return { 'Access-Control-Allow-Origin': allow, 'Access-Control-Allow-Methods': 'GET, OPTIONS', 'Access-Control-Max-Age': '86400', Vary: 'Origin' };
}

function json(body, status, cors) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...cors } });
}

async function readLimited(res, max) {
  const reader = res.body?.getReader();
  if (!reader) return { text: '', truncated: false };
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > max) { await reader.cancel(); return { text: null, truncated: true }; }
    chunks.push(value);
  }
  const all = new Uint8Array(size);
  let o = 0; for (const c of chunks) { all.set(c, o); o += c.byteLength; }
  return { text: new TextDecoder().decode(all), truncated: false };
}

async function timedFetch(url, init = {}, fetchImpl = fetch) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  try { return await fetchImpl(url, { ...init, signal: ctrl.signal }); } finally { clearTimeout(t); }
}

export async function dohTxt(name, fetchImpl = fetch) {
  const res = await timedFetch(`${DOH}?name=${encodeURIComponent(name)}&type=TXT`, { headers: { accept: 'application/dns-json' } }, fetchImpl);
  if (!res.ok) throw new Error(`DNS answered HTTP ${res.status}`);
  const j = await res.json();
  return (j.Answer || []).filter((a) => a.type === 16).map((a) => {
    const s = String(a.data);
    const parts = s.match(/"((?:[^"\\]|\\.)*)"/g);
    return parts ? parts.map((p) => p.slice(1, -1).replace(/\\(.)/g, '$1')).join('') : s;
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
  let res;
  try { res = await timedFetch(url, { redirect: 'manual', headers: { 'user-agent': 'Signet (+https://github.com/ry-ops/signet)' } }, fetchImpl); }
  catch (e) { return { url, ok: false, error: e.name === 'AbortError' ? 'Timed out.' : 'Could not connect over HTTPS (DNS, TLS certificate or network error).' }; }
  if (res.status >= 300 && res.status < 400) return { url, ok: false, status: res.status, error: 'The policy URL redirects. RFC 8461 says senders must not follow redirects.' };
  if (res.status !== 200) return { url, ok: false, status: res.status, error: `HTTP ${res.status}.` };
  const ct = res.headers.get('content-type') || '';
  const body = await readLimited(res, MAX_POLICY_BYTES);
  if (body.truncated) return { url, ok: false, error: 'Policy file is larger than 64 KB.' };
  const policy = parseMtaStsPolicy(body.text);
  const warnings = [];
  if (!/^text\/plain/i.test(ct)) warnings.push(`Content-Type is "${ct || 'missing'}"; RFC 8461 asks for text/plain.`);
  return { url, ok: policy.errors.length === 0, status: 200, policy, warnings, text: body.text };
}

export function checkSvg(svg) {
  const checks = [];
  const add = (ok, text) => checks.push({ ok, text });
  add(/<svg[\s>]/i.test(svg), 'Is an SVG file.');
  add(/baseProfile\s*=\s*["']tiny-ps["']/i.test(svg), 'Uses the SVG Tiny Portable/Secure profile (baseProfile="tiny-ps").');
  add(/version\s*=\s*["']1\.2["']/i.test(svg), 'Declares version="1.2".');
  add(/<title[\s>]/i.test(svg), 'Has a <title> element.');
  add(!/<script[\s>]/i.test(svg), 'Contains no scripts.');
  const lowerSvg = svg.toLowerCase();
  const svgStart = lowerSvg.indexOf('<svg');
  let rootHasPosition = false;
  if (svgStart >= 0) {
    const afterSvg = lowerSvg[svgStart + 4];
    if (afterSvg === undefined || afterSvg === '>' || afterSvg === ' ' || afterSvg === '\t' || afterSvg === '\r' || afterSvg === '\n' || afterSvg === '\f') {
      const svgEnd = lowerSvg.indexOf('>', svgStart + 4);
      if (svgEnd >= 0) {
        const rootTag = svg.slice(svgStart + 4, svgEnd);
        let i = 0;
        while (i < rootTag.length) {
          while (i < rootTag.length && (rootTag[i] === ' ' || rootTag[i] === '\t' || rootTag[i] === '\r' || rootTag[i] === '\n' || rootTag[i] === '\f')) i++;
          if (i >= rootTag.length) break;
          if (rootTag[i] === '/' || rootTag[i] === '>') { i++; continue; }
          const nameStart = i;
          while (i < rootTag.length && rootTag[i] !== '=' && rootTag[i] !== ' ' && rootTag[i] !== '\t' && rootTag[i] !== '\r' && rootTag[i] !== '\n' && rootTag[i] !== '\f' && rootTag[i] !== '/' && rootTag[i] !== '>') i++;
          const name = rootTag.slice(nameStart, i).toLowerCase();
          while (i < rootTag.length && (rootTag[i] === ' ' || rootTag[i] === '\t' || rootTag[i] === '\r' || rootTag[i] === '\n' || rootTag[i] === '\f')) i++;
          if (rootTag[i] === '=') {
            i++;
            while (i < rootTag.length && (rootTag[i] === ' ' || rootTag[i] === '\t' || rootTag[i] === '\r' || rootTag[i] === '\n' || rootTag[i] === '\f')) i++;
            if (rootTag[i] === '"' || rootTag[i] === "'") {
              i = rootTag.indexOf(rootTag[i], i + 1);
              if (i < 0) break;
              i++;
            } else {
              while (i < rootTag.length && rootTag[i] !== ' ' && rootTag[i] !== '\t' && rootTag[i] !== '\r' && rootTag[i] !== '\n' && rootTag[i] !== '\f' && rootTag[i] !== '/' && rootTag[i] !== '>') i++;
            }
          }
          if (name === 'x' || name === 'y') rootHasPosition = true;
        }
      }
    }
  }
  add(!rootHasPosition, 'Root <svg> has no x= or y= attributes.');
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
  let u;
  try { u = new URL(logo); } catch { return { ok: false, record: rec, error: 'The logo link isn\'t a valid URL.' }; }
  if (u.protocol !== 'https:') return { ok: false, record: rec, error: 'The logo link must use https.' };
  let res;
  try { res = await timedFetch(u.toString(), { redirect: 'follow' }, fetchImpl); }
  catch { return { ok: false, record: rec, logo, error: 'Could not download the logo.' }; }
  if (res.status !== 200) return { ok: false, record: rec, logo, error: `Logo download answered HTTP ${res.status}.` };
  const body = await readLimited(res, MAX_SVG_BYTES);
  if (body.truncated) return { ok: false, record: rec, logo, error: 'Logo is larger than 32 KB (the BIMI limit).' };
  const checks = checkSvg(body.text);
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
        const d = String(p.get('domain') || '').toLowerCase().replace(/\.$/, '');
        if (!isValidDomain(d)) return json({ error: 'Give a valid domain.' }, 400, cors);
        return json(await mtaSts(d, fetchImpl), 200, cors);
      }
      if (url.pathname === '/bimi') {
        const d = String(p.get('domain') || '').toLowerCase().replace(/\.$/, '');
        const sel = String(p.get('selector') || 'default').toLowerCase();
        if (!isValidDomain(d) || !/^[a-z0-9_-]{1,63}$/.test(sel)) return json({ error: 'Give a valid domain and selector.' }, 400, cors);
        return json(await bimi(d, sel, fetchImpl), 200, cors);
      }
      if (url.pathname === '/dns') {
        const name = String(p.get('name') || '').toLowerCase();
        const type = String(p.get('type') || 'TXT').toUpperCase();
        if (!isValidDomain(name) || !ALLOWED_TYPES.has(type)) return json({ error: 'Give a valid name and one of TXT, MX, A, AAAA, CNAME.' }, 400, cors);
        const res = await timedFetch(`${DOH}?name=${encodeURIComponent(name)}&type=${type}`, { headers: { accept: 'application/dns-json' } }, fetchImpl);
        return new Response(await res.text(), { status: res.status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...cors } });
      }
      if (url.pathname === '/' || url.pathname === '/health') return json({ ok: true, endpoints: ['/mta-sts', '/bimi', '/dns'] }, 200, cors);
      return json({ error: 'Not found.' }, 404, cors);
    } catch (e) {
      return json({ error: 'The check failed.' }, 502, cors);
    }
  },
};
