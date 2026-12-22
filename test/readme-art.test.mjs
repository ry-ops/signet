// The README animations are drawn from real runs of the site's code, so they must match it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { render } from '../scripts/readme-art.mjs';

const ROOT = new URL('../', import.meta.url);

test('README animations match what scripts/readme-art.mjs draws from the current code', async () => {
  const files = await render();
  const names = Object.keys(files).sort();
  assert.deepEqual((await readdir(new URL('docs/anim/', ROOT))).filter((f) => f.endsWith('.svg')).sort(), names);
  for (const name of names) {
    const committed = await readFile(new URL(`docs/anim/${name}`, ROOT), 'utf8');
    assert.equal(committed, files[name], `docs/anim/${name} is stale: run node scripts/readme-art.mjs`);
  }
});

test('each animation is accessible, self-contained and still under reduced motion', async () => {
  const files = await render();
  for (const [name, svg] of Object.entries(files)) {
    assert.match(svg, /^<svg [^>]*role="img"/, name);
    assert.match(svg, /<title[^>]*>[^<]+<\/title>/, name);
    assert.match(svg, /<desc[^>]*>[^<]+<\/desc>/, name);
    assert.match(svg, /prefers-reduced-motion:\s*reduce/, name);
    assert.doesNotMatch(svg, /<script|<foreignObject|href=|url\((?!#)|@import|\bon[a-z]+=|@[a-z0-9-]+\.(com|dev)\b/i, name);
  }
});

test('the README shows every animation and no screenshots', async () => {
  const readme = await readFile(new URL('README.md', ROOT), 'utf8');
  for (const name of Object.keys(await render())) assert.ok(readme.includes(`(docs/anim/${name})`), name);
  assert.doesNotMatch(readme, /docs\/screenshots\//);
});
