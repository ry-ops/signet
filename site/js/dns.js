// DNS over HTTPS client (JSON API). Runs in the browser and in Node tests.
// Tries Cloudflare first, then Google. An optional Worker URL can be used as
// a last resort if a browser blocks both public resolvers.

export const TYPES = { A: 1, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 };
const TYPE_NAMES = Object.fromEntries(Object.entries(TYPES).map(([k, v]) => [v, k]));

export const RESOLVERS = [
  { name: 'Cloudflare', url: 'https://cloudflare-dns.com/dns-query', headers: { accept: 'application/dns-json' } },
  { name: 'Google', url: 'https://dns.google/resolve', headers: {} },
];

/**
 * Turn a TXT "data" string into the record's text.
 * Cloudflare returns quoted character-strings ("a" "b"), possibly with
 * \" and \DDD escapes. Google usually returns the joined text unquoted.
 */
export function txtData(data) {
  const s = String(data ?? '').trim();
  if (!s.startsWith('"')) return s;
  let out = '';
  let i = 0;
  while (i < s.length) {
    if (s[i] !== '"') { i++; continue; }
    i++; // opening quote
    while (i < s.length && s[i] !== '"') {
      if (s[i] === '\\' && i + 1 < s.length) {
        const dec = s.slice(i + 1, i + 4);
        if (/^\d{3}$/.test(dec)) { out += String.fromCharCode(parseInt(dec, 10)); i += 4; }
        else { out += s[i + 1]; i += 2; }
      } else { out += s[i]; i++; }
    }
    i++; // closing quote
  }
  return out;
}

export function isValidDomain(name) {
  const d = String(name || '').trim().replace(/\.$/, '').toLowerCase();
  if (d.length < 1 || d.length > 253) return false;
  return d.split('.').every((l) => /^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?$/.test(l)) && d.includes('.');
}

/** Normalise what a person typed: strips scheme, path, email local part, trailing dot. */
export function cleanDomain(input) {
  let d = String(input || '').trim().toLowerCase();
  d = d.replace(/^[a-z]+:\/\//, '');
  if (d.includes('@')) d = d.split('@').pop();
  d = d.split(/[\/?#:\s]/)[0];
  return d.replace(/\.$/, '');
}

/**
 * Make a resolver function: resolve(name, type) -> { status, answers, ad, via }.
 * status: 'NOERROR' | 'NXDOMAIN' | 'SERVFAIL' | 'ERROR'
 * answers: [{ name, type: 'TXT'|..., data }] — TXT data is already unquoted.
 */
export function makeResolver({ fetchImpl = globalThis.fetch, workerUrl = '', timeoutMs = 8000 } = {}) {
  const cache = new Map();
  const sources = [...RESOLVERS];
  if (workerUrl) sources.push({ name: 'Worker', url: workerUrl.replace(/\/$/, '') + '/dns', headers: {} });

  async function once(src, name, type) {
    const url = `${src.url}?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), timeoutMs) : null;
    try {
      const res = await fetchImpl(url, { headers: src.headers, signal: ctrl?.signal });
      if (!res.ok) throw new Error(`${src.name} answered HTTP ${res.status}`);
      return await res.json();
    } finally { if (timer) clearTimeout(timer); }
  }

  return async function resolve(name, type = 'TXT') {
    const key = `${name.toLowerCase()}|${type}`;
    if (cache.has(key)) return cache.get(key);
    const p = (async () => {
      const errors = [];
      for (const src of sources) {
        try {
          const j = await once(src, name, type);
          const code = j.Status;
          const status = code === 0 ? 'NOERROR' : code === 3 ? 'NXDOMAIN' : code === 2 ? 'SERVFAIL' : `RCODE${code}`;
          // Anything but NOERROR or NXDOMAIN (SERVFAIL, REFUSED, ...) means this resolver couldn't answer.
          if (code !== 0 && code !== 3) {
            errors.push(`${src.name}: ${status}`);
            if (src !== sources[sources.length - 1]) continue;
            return { status: status === 'SERVFAIL' ? 'SERVFAIL' : 'ERROR', answers: [], cnames: [], ad: false, via: src.name, error: errors.join('; ') };
          }
          const want = TYPES[type];
          const answers = (j.Answer || [])
            .filter((a) => a.type === want)
            .map((a) => ({ name: String(a.name).replace(/\.$/, ''), type: TYPE_NAMES[a.type] || String(a.type), data: a.type === TYPES.TXT ? txtData(a.data) : String(a.data) }));
          const cnames = (j.Answer || []).filter((a) => a.type === TYPES.CNAME).map((a) => String(a.data).replace(/\.$/, ''));
          return { status, answers, cnames, ad: !!j.AD, via: src.name };
        } catch (e) {
          errors.push(`${src.name}: ${e.name === 'AbortError' ? 'timed out' : e.message}`);
        }
      }
      return { status: 'ERROR', answers: [], cnames: [], ad: false, via: null, error: errors.join('; ') };
    })();
    cache.set(key, p);
    return p;
  };
}

/** Count how many DNS queries a resolver made (used by tests). */
export function countingResolver(resolve) {
  const fn = async (n, t) => { fn.calls.push(`${n}|${t}`); return resolve(n, t); };
  fn.calls = [];
  return fn;
}
