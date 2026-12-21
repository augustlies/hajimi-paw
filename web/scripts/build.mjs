import { mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const src = join(root, 'src');
const dist = join(root, 'dist');

const files = ['index.html', 'style.css', 'app.js'];
await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });

let html = await readFile(join(src, 'index.html'), 'utf8');
const css = await readFile(join(src, 'style.css'), 'utf8');
const js = await readFile(join(src, 'app.js'), 'utf8');

// Inline assets at build time for a tiny, zero-dependency embedded bundle.
const STAMP = '2.0.0';
html = html.replace('/*__INLINE_CSS__*/', () => css).replace('/*__INLINE_JS__*/', () => js);
await writeFile(join(dist, 'index.html'), html);
await writeFile(join(dist, 'style.css'), css);
await writeFile(join(dist, 'app.js'), js);
console.log(`built web/dist (${files.join(', ')}) v${STAMP}`);
