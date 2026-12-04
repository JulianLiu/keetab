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

// kdbxweb's UMD build requires Node's `crypto` and `@xmldom/xmldom` as
// externals. Both are only used in fallbacks that cannot run in a browser, so
// they are replaced with shims that throw if ever reached.
const KDBXWEB_ALIASES = {
  crypto: resolve(root, 'src/shims/node-crypto.cjs'),
  '@xmldom/xmldom': resolve(root, 'src/shims/xmldom.cjs'),
};

// ---- kdbxweb, pre-built and minified ---------------------------------------
// Our own source stays unminified so the installed script is readable, but
// kdbxweb is 322 KB of generated code that nobody audits by eye — minifying
// just that part saves ~185 KB of parse time on every page load.
const kdbxwebPrebuilt = await build({
  entryPoints: [resolve(root, 'node_modules/kdbxweb/dist/kdbxweb.js')],
  bundle: true,
  format: 'cjs',
  target: TARGETS,
  platform: 'browser',
  write: false,
  minify: true,
  legalComments: 'none',
  alias: KDBXWEB_ALIASES,
});

const kdbxwebPlugin = {
  name: 'kdbxweb-prebuilt',
  setup(b) {
    b.onResolve({ filter: /^kdbxweb$/ }, () => ({
      path: 'kdbxweb',
      namespace: 'kdbxweb-prebuilt',
    }));
    b.onLoad({ filter: /.*/, namespace: 'kdbxweb-prebuilt' }, () => ({
      contents: kdbxwebPrebuilt.outputFiles[0].text,
      loader: 'js',
    }));
  },
};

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
  plugins: [kdbxwebPlugin],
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
  Math.round(final.length / 1024) + ' KB; kdbxweb: ' +
  Math.round(kdbxwebPrebuilt.outputFiles[0].text.length / 1024) + ' KB; argon2 worker payload: ' +
  Math.round(argon2WorkerJs.length / 1024) + ' KB)'
);
