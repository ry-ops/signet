// Builds the deployable site into _site/: copies site/ and inlines styles.css into each page,
// so the first paint needs no extra request. Run: node scripts/build.mjs [outDir]
import { cpSync, readFileSync, writeFileSync, rmSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const out = process.argv[2] || '_site';
rmSync(out, { recursive: true, force: true });
cpSync('site', out, { recursive: true });
const css = readFileSync('site/styles.css', 'utf8');
for (const page of readdirSync(out).filter((f) => f.endsWith('.html'))) {
  const file = join(out, page);
  const html = readFileSync(file, 'utf8');
  // 404.html is served at any path, so its font links must be absolute.
  const pageCss = page === '404.html' ? css.replaceAll('url(fonts/', 'url(/signet/fonts/') : css;
  const link = /<link rel="stylesheet" href="[^"]*styles\.css" data-inline>/;
  if (!link.test(html)) throw new Error(`${page}: no inline-able stylesheet link`);
  writeFileSync(file, html.replace(link, () => `<style>${pageCss}</style>`));
}
console.log(`Built ${out}/`);
