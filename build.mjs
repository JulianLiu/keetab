// Build script: bundles src/ into dist/keepass.user.js as an IIFE, inlines an
// @noble/hashes argon2 bundle for the Worker, bundles kdbxweb into the script
// so it has no runtime dependencies at all, and prepends the userscript
// metadata header.

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = __dirname;

const metadata = readFileSync(resolve(root, 'src/metadata.txt'), 'utf8');
const TARGETS = ['chrome100', 'firefox100', 'safari16'];

const ARGON2_PLACEHOLDER_RE = /"__ARGON2_WORKER_JS__"|'__ARGON2_WORKER_JS__'/;
const KDBXWEB_PLACEHOLDER_RE = /"__KDBXWEB_MODULE__"|'__KDBXWEB_MODULE__'/;

// kdbxweb's UMD build requires Node's `crypto` and `@xmldom/xmldom` as
// externals. Both are only used in fallbacks that cannot run in a browser, so
// they are replaced with shims that throw if ever reached.
const KDBXWEB_ALIASES = {
  crypto: resolve(root, 'src/shims/node-crypto.cjs'),
  '@xmldom/xmldom': resolve(root, 'src/shims/xmldom.cjs'),
};

// ---- kdbxweb, pre-built and minified ---------------------------------------
// Our own source stays unminified so the installed script is readable, but
// kdbxweb is 322 KB of generated code that nobody audits by eye. It is built
// separately and spliced in verbatim at the end (see KDBXWEB_PLACEHOLDER_RE):
// bundling it through the main build would make esbuild re-print it unminified
// and inflate it back to ~225 KB.
const kdbxwebPrebuilt = await build({
  entryPoints: [resolve(root, 'node_modules/kdbxweb/dist/kdbxweb.js')],
  bundle: true,
  format: 'iife',
  globalName: 'kdbxweb',
  target: TARGETS,
  platform: 'browser',
  write: false,
  minify: true,
  legalComments: 'none',
  alias: KDBXWEB_ALIASES,
});

// `var kdbxweb=(()=>{…})();` -> `(()=>{…})()`, an expression we can splice in.
const kdbxwebText = kdbxwebPrebuilt.outputFiles[0].text.trim();
const KDBXWEB_IIFE_PREFIX = 'var kdbxweb=';
if (!kdbxwebText.startsWith(KDBXWEB_IIFE_PREFIX)) {
  console.error('Unexpected kdbxweb IIFE shape; expected it to start with "' + KDBXWEB_IIFE_PREFIX + '".');
  process.exit(1);
}
const kdbxwebExpression = kdbxwebText
  .slice(KDBXWEB_IIFE_PREFIX.length)
  .replace(/;+$/, '');

// ---- argon2 payload for the Worker -----------------------------------------
// The Worker can't import from the main bundle, and we must not eval, so it
// gets its own self-contained IIFE exposing `nobleArgon2`.
const workerPayload = await build({
  stdin: {
    contents: 'export { argon2d, argon2i, argon2id } from "@noble/hashes/argon2.js";',
    resolveDir: root,
    sourcefile: 'argon2-worker-entry.js',
  },
  bundle: true,
  format: 'iife',
  globalName: 'nobleArgon2',
  target: TARGETS,
  platform: 'browser',
  write: false,
  minify: true,
  legalComments: 'none',
});

const argon2WorkerJs = workerPayload.outputFiles[0].text;
const argon2Literal = JSON.stringify(argon2WorkerJs);

// ---- the userscript ---------------------------------------------------------
const result = await build({
  entryPoints: [resolve(root, 'src/main.js')],
  bundle: true,
  format: 'iife',
  target: TARGETS,
  platform: 'browser',
  write: false,
  loader: { '.css': 'text' },
  legalComments: 'none',
  minify: false,
  sourcemap: false,
  alias: {
    kdbxweb: resolve(root, 'src/shims/kdbxweb-module.js'),
  },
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
if (!KDBXWEB_PLACEHOLDER_RE.test(bundled)) {
  console.error('kdbxweb placeholder not found in bundled output. Check src/shims/kdbxweb-module.js.');
  process.exit(1);
}
// Function replacers: the payloads contain `$` sequences that String.replace
// would otherwise interpret as substitution patterns.
bundled = bundled
  .replace(KDBXWEB_PLACEHOLDER_RE, () => '(' + kdbxwebExpression + ')')
  .replace(ARGON2_PLACEHOLDER_RE, () => argon2Literal);

const final = metadata.trim() + '\n\n' + bundled;
mkdirSync(resolve(root, 'dist'), { recursive: true });
writeFileSync(resolve(root, 'dist/keepass.user.js'), final);

console.log(
  'Built dist/keepass.user.js (' +
  Math.round(final.length / 1024) + ' KB; kdbxweb: ' +
  Math.round(kdbxwebText.length / 1024) + ' KB; argon2 worker payload: ' +
  Math.round(argon2WorkerJs.length / 1024) + ' KB)'
);
