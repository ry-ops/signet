// Counts Signet's tests: per test file, and per exported function.
// A test counts for a function when its body calls the function, directly or through a helper
// defined at the top of that test file, and the test file imports the function's module.
// scripts/page.py prints these numbers on the page; test/site.test.mjs checks they still match.
// Run: node scripts/testcounts.mjs   (prints JSON)
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const MODULES = ['site/js/dns.js', 'site/js/spf.js', 'site/js/dkim.js', 'site/js/dmarc.js', 'site/js/extras.js', 'site/js/score.js', 'worker/src/index.js'];

const calls = (text, fn) => new RegExp(`\\b${fn}\\s*\\(`).test(text);

/** Split a test file into its top part (imports, helpers) and its test() blocks. */
export function splitTests(src) {
  const [preamble, ...blocks] = src.split(/\ntest\(/);
  return { preamble, blocks: blocks.map((b) => ({ name: (b.match(/^'([^']*)'/) || [])[1] || '', body: b })) };
}

/** Top-level helpers in a test file's preamble: name -> source. */
export function helpers(preamble) {
  const out = {};
  let cur = null;
  for (const line of preamble.split('\n')) {
    const m = line.match(/^(?:async function|function|const)\s+(\w+)/);
    if (m) { cur = m[1]; out[cur] = line; }
    else if (/^\S/.test(line) && !/^[}\])]/.test(line)) cur = null;
    else if (cur) out[cur] += '\n' + line;
  }
  return out;
}

export function countTests(root = '.') {
  const files = readdirSync(`${root}/test`).filter((f) => f.endsWith('.test.mjs')).sort().map((file) => {
    const src = readFileSync(`${root}/test/${file}`, 'utf8');
    const { preamble, blocks } = splitTests(src);
    return { file, src, blocks, helpers: helpers(preamble) };
  });
  const functions = [];
  for (const mod of MODULES) {
    const src = readFileSync(`${root}/${mod}`, 'utf8');
    for (const [, fn] of src.matchAll(/export (?:async )?function (\w+)/g)) {
      let tests = 0;
      for (const f of files) {
        if (!f.src.includes(`../${mod}`)) continue;
        const via = Object.entries(f.helpers).filter(([, body]) => calls(body, fn)).map(([name]) => name);
        tests += f.blocks.filter((b) => calls(b.body, fn) || via.some((h) => calls(b.body, h))).length;
      }
      functions.push({ module: mod, fn, tests });
    }
  }
  const total = files.reduce((n, f) => n + f.blocks.length, 0);
  return { total, files: files.map((f) => ({ file: f.file, tests: f.blocks.length })), functions };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) console.log(JSON.stringify(countTests(), null, 2));
