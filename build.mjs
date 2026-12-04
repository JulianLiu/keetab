// Build script: bundles src/ into dist/keepass.user.js as an IIFE, inlines an
// @noble/hashes argon2 bundle for the Worker into argon2-loader.js, and
// prepends the userscript metadata header.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = __dirname;

const metadata = readFileSync(resolve(root, 'src/metadata.txt'), 'utf8');

const ARGON2_PLACEHOLDER_RE = /"__ARGON2_WORKER_JS__"|'__ARGON2_WORKER_JS__'/;

// The Worker can't import from the main bundle, and we must not eval, so it
// gets its own self-contained IIFE exposing `nobleArgon2`. Only the three
// Argon2 variants are pulled in.
const workerPayload = await build({
  stdin: {
    contents: 'export { argon2d, argon2i, argon2id } from "@noble/hashes/argon2.js";',
    resolveDir: root,
    sourcefile: 'argon2-worker-entry.js',
  },
  bundle: true,
  format: 'iife',
  globalName: 'nobleArgon2',
  target: ['chrome100', 'firefox100', 'safari16'],
  platform: 'browser',
  write: false,
  minify: true,
  legalComments: 'none',
});

const argon2WorkerJs = workerPayload.outputFiles[0].text;
const argon2Literal = JSON.stringify(argon2WorkerJs);

const result = await build({
  entryPoints: [resolve(root, 'src/main.js')],
  bundle: true,
  format: 'iife',
  target: ['chrome100', 'firefox100', 'safari16'],
  platform: 'browser',
  write: false,
  loader: { '.css': 'text' },
  legalComments: 'none',
  minify: false,
  sourcemap: false,
  define: {
    'process.env.NODE_ENV': '"production"',
  },
  banner: { js: '/* eslint-disable */' },
});

if (result.outputFiles.length !== 1) {
  console.error('Unexpected output count', result.outputFiles.length);
  process.exit(1);
}

let bundled = result.outputFiles[0].text;

if (!ARGON2_PLACEHOLDER_RE.test(bundled)) {
  console.error('Argon2 worker placeholder not found in bundled output. Check src/argon2-loader.js.');
  process.exit(1);
}
bundled = bundled.replace(ARGON2_PLACEHOLDER_RE, () => argon2Literal);

const final = metadata.trim() + '\n\n' + bundled;
mkdirSync(resolve(root, 'dist'), { recursive: true });
writeFileSync(resolve(root, 'dist/keepass.user.js'), final);

console.log(
  'Built dist/keepass.user.js (' +
  Math.round(final.length / 1024) + ' KB; argon2 worker payload: ' +
  Math.round(argon2WorkerJs.length / 1024) + ' KB)'
);
