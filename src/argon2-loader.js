// Argon2 loader using a dedicated Worker.
//
// Loading the argon2-browser UMD via runtime `eval` / `new Function` is
// blocked on sites with strict CSP (`unsafe-eval`) or Trusted Types
// (e.g. github.com, google.com). Tampermonkey's userscript sandbox does NOT
// reliably escape those policies on Chromium.
//
// Workers run with their own CSP context, and `Worker(blob:URL)` is the
// canonical escape hatch. We:
//   * Embed the argon2 UMD source as a string at build time.
//   * Build a Worker source that = argon2 UMD + a postMessage hash handler.
//   * Spawn it via Blob → URL.createObjectURL → Worker.
//   * If the page enforces Trusted Types, we register a tiny TT policy that
//     vouches for the blob: URL.
//
// The argon2 UMD detects the worker context via `typeof importScripts` and
// falls through to `A.argon2 = I()` where `A = this = self` (the worker
// global), so `self.argon2` becomes available.
//
// Failure modes we must survive (all verified against headless Chrome):
//   1. Page CSP forbids `worker-src blob:` — `new Worker()` *succeeds*, then
//      an `error` event arrives with an empty message. Needs classifying,
//      otherwise the user just sees "worker crashed".
//   2. Page CSP allows the blob worker but forbids WebAssembly (no
//      `'wasm-unsafe-eval'` in `script-src`) — emscripten aborts inside an
//      unhandled promise rejection and *nothing* is delivered to the main
//      thread. The hash promise would never settle, so we forward worker-side
//      `unhandledrejection` as a `fatal` message and keep a request timeout.
//   3. Trusted Types rejects the blob URL — `new Worker()` throws. Already
//      handled, kept as-is.
// A dead worker is respawned on the next request (once per request), and the
// worker is terminated as soon as no hash is in flight so the ~80 MB WASM heap
// is not retained for the lifetime of the tab.

// __ARGON2_BUNDLED_JS__ is replaced at build time with a JSON-encoded string
// of the entire vendor/argon2-bundled.min.js file.
const ARGON2_BUNDLED_JS = '__ARGON2_BUNDLED_JS__';

// Per-request ceiling. Deliberately generous: a KDBX with a large memory cost
// can legitimately take tens of seconds. The point is to never hang forever
// when the worker dies silently (Chrome can also kill a worker under memory
// pressure without firing anything).
const REQUEST_TIMEOUT_MS = 120_000;

// How long a `securitypolicyviolation` report stays usable for attribution.
const CSP_ATTRIBUTION_MS = 5_000;

let workerInfoPromise = null;
let currentInfo = null;
// Number of hashes requested via the kdbxweb impl, counted from the moment
// kdbxweb calls us (synchronously) until the hash settles — including the
// window before a worker exists, so releaseArgon2() can't kill a worker a
// request is about to use.
let activeHashes = 0;
let releaseWhenIdle = false;
let cspListenerInstalled = false;
let lastCspViolation = null;

// Errors that mean "the worker plumbing failed", as opposed to Argon2 itself
// rejecting the parameters. Only these are retried on a freshly spawned worker.
class WorkerFailure extends Error {
  constructor(message) {
    super(message);
    this.name = 'WorkerFailure';
    this.retriable = true;
  }
}

function installCspListener() {
  if (cspListenerInstalled) return;
  if (typeof document === 'undefined' || typeof document.addEventListener !== 'function') return;
  cspListenerInstalled = true;
  document.addEventListener('securitypolicyviolation', (e) => {
    const directive = e.violatedDirective || e.effectiveDirective || '';
    const blockedURI = e.blockedURI || '';
    // Only worker/script-ish violations can explain a dead Argon2 worker.
    if (!/worker|script|trusted/i.test(directive) && !/^blob:/i.test(blockedURI)) return;
    lastCspViolation = { directive, blockedURI, ts: Date.now() };
  });
}

function freshCspViolation() {
  if (!lastCspViolation) return null;
  if (Date.now() - lastCspViolation.ts > CSP_ATTRIBUTION_MS) return null;
  return lastCspViolation;
}

const UNLOCK_HINT =
  'Unlock once on a permissive site (any page without a strict CSP) — every ' +
  'other tab, including this one, then reuses the AES-GCM entry cache instead ' +
  'of running Argon2.';

// Turn a Worker `error` event into something a human can act on. Chrome gives
// us no message at all when the worker *script* was blocked, which is by far
// the most common cause, so we correlate with the CSP violation report.
function describeWorkerError(e) {
  const msg = e && e.message;
  if (msg) {
    const where = e.filename ? ` (${e.filename}:${e.lineno || 0})` : '';
    return 'Argon2 worker threw: ' + msg + where;
  }
  const v = freshCspViolation();
  if (v) {
    return (
      'Argon2 worker was blocked by this page\'s Content Security Policy (' +
      (v.directive || 'unknown directive') +
      (v.blockedURI ? ', blocked ' + v.blockedURI : '') +
      '). Argon2 needs "worker-src blob:" plus WebAssembly ("wasm-unsafe-eval"). ' +
      UNLOCK_HINT
    );
  }
  return (
    'Argon2 worker failed to start and the browser reported no reason. This ' +
    'page\'s CSP most likely forbids "worker-src blob:" (or Trusted Types ' +
    'rejected the blob URL). ' + UNLOCK_HINT
  );
}

function getTrustedTypePolicy() {
  if (getTrustedTypePolicy._cached !== undefined) return getTrustedTypePolicy._cached;
  const tt = (typeof globalThis !== 'undefined' && globalThis.trustedTypes) ||
    (typeof window !== 'undefined' && window.trustedTypes);
  if (!tt || typeof tt.createPolicy !== 'function') {
    getTrustedTypePolicy._cached = null;
    return null;
  }
  try {
    const policy = tt.createPolicy('keepass-userscript-argon2', {
      createScriptURL: (url) => url,
    });
    getTrustedTypePolicy._cached = policy;
    return policy;
  } catch (e) {
    // Policy creation may be disallowed by the document, or the name may
    // already be taken. Either way, fall back to the raw URL.
    console.warn('[KeePass] Trusted Types policy creation failed', e);
    getTrustedTypePolicy._cached = null;
    return null;
  }
}

function startWorker() {
  installCspListener();

  // Worker source: argon2 UMD (sets self.argon2) + message router.
  //
  // The `unhandledrejection` forwarder is essential: when the page CSP blocks
  // WebAssembly, emscripten aborts inside a promise nobody awaits, and the
  // worker never posts anything — the main thread would wait forever.
  const handler =
    ';self.addEventListener("message",function(e){' +
    'var d=e.data;' +
    'if(!d||d.type!=="hash")return;' +
    'try{' +
    'self.argon2.hash(d.params).then(function(r){' +
    'self.postMessage({id:d.id,hash:r.hash});' +
    '}).catch(function(err){' +
    'self.postMessage({id:d.id,error:String((err&&err.message)||err)});' +
    '});' +
    '}catch(err){' +
    'self.postMessage({id:d.id,error:String((err&&err.message)||err)});' +
    '}' +
    '});' +
    'self.addEventListener("unhandledrejection",function(e){' +
    'self.postMessage({type:"fatal",error:String((e.reason&&e.reason.message)||e.reason||"unhandled rejection")});' +
    '});';

  const wrapperSrc = ARGON2_BUNDLED_JS + handler;
  const blob = new Blob([wrapperSrc], { type: 'application/javascript' });
  const url = URL.createObjectURL(blob);
  const tt = getTrustedTypePolicy();
  let safeUrl;
  try {
    safeUrl = tt ? tt.createScriptURL(url) : url;
  } catch (e) {
    safeUrl = url;
  }

  let worker;
  try {
    worker = new Worker(safeUrl);
  } catch (e) {
    URL.revokeObjectURL(url);
    throw new Error(
      'Cannot start Argon2 Worker. Page CSP likely forbids worker-src blob: ' +
      'or Trusted Types blocks blob: script URLs. (' + (e && e.message || e) + ') ' +
      UNLOCK_HINT
    );
  }

  const pending = new Map();
  let nextId = 1;
  let dead = false;
  let deadReason = null;
  let info = null;

  function die(reason) {
    if (dead) return;
    dead = true;
    deadReason = reason;
    const inFlight = Array.from(pending.values());
    pending.clear();
    // Drop the cached promise so the next request spawns a fresh worker.
    invalidate(info);
    for (const cb of inFlight) cb.reject(reason);
  }

  worker.addEventListener('message', (e) => {
    const data = e.data || {};
    if (data.type === 'fatal') {
      die(new WorkerFailure('Argon2 worker aborted: ' + (data.error || 'unknown error')));
      return;
    }
    const { id, hash, error } = data;
    const cb = pending.get(id);
    if (!cb) return;
    pending.delete(id);
    if (error) cb.reject(new Error('Argon2: ' + error)); // Argon2-level: not retriable
    else cb.resolve(hash instanceof Uint8Array ? hash : new Uint8Array(hash));
  });

  worker.addEventListener('error', (e) => {
    console.error('[KeePass] argon2 worker error', e);
    die(new WorkerFailure(describeWorkerError(e)));
  });

  // A message that cannot be deserialized cannot be matched to a pending id,
  // so those requests would hang. Treat it as fatal; the respawn covers us.
  worker.addEventListener('messageerror', (e) => {
    console.error('[KeePass] argon2 messageerror', e);
    die(new WorkerFailure('Argon2 worker sent a message the browser could not deserialize'));
  });

  function post(params) {
    if (dead) {
      return Promise.reject(new WorkerFailure(deadReason || 'Argon2 worker is not running'));
    }
    const id = nextId++;
    return new Promise((resolve, reject) => {
      // A worker that never answers is either dead or hung; kill it so the
      // retry runs on a fresh one instead of waiting another full timeout.
      const timer = setTimeout(() => {
        die(new WorkerFailure(
          'Argon2 worker did not respond within ' + Math.round(REQUEST_TIMEOUT_MS / 1000) +
          's. It was most likely killed by the browser or blocked by this page\'s CSP. ' +
          UNLOCK_HINT
        ));
      }, REQUEST_TIMEOUT_MS);

      pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (err) => { clearTimeout(timer); reject(err); },
      });

      try {
        worker.postMessage({ type: 'hash', id, params });
      } catch (e) {
        pending.delete(id);
        clearTimeout(timer);
        reject(new WorkerFailure(
          'Failed to post hash request to the Argon2 worker: ' + (e && e.message || e)
        ));
      }
    });
  }

  info = {
    worker,
    post,
    terminate: () => {
      dead = true;
      try { worker.terminate(); } catch (e) { /* already gone */ }
      URL.revokeObjectURL(url);
    },
  };
  return info;
}

function invalidate(info) {
  if (info && currentInfo !== info) return;
  currentInfo = null;
  workerInfoPromise = null;
  // Force kdbxweb to be re-wired against the next worker.
  ensureArgon2Wired._wired = false;
}

function ensureWorker() {
  if (workerInfoPromise) return workerInfoPromise;
  workerInfoPromise = new Promise((resolve, reject) => {
    try {
      currentInfo = startWorker();
      resolve(currentInfo);
    } catch (e) {
      workerInfoPromise = null;
      reject(e);
    }
  });
  return workerInfoPromise;
}

// Free the worker (and its WASM heap) as soon as no hash is in flight. Called
// after every successful unlock so tabs don't sit on ~80 MB forever.
export function releaseArgon2() {
  if (activeHashes > 0) {
    releaseWhenIdle = true;
    return;
  }
  releaseWhenIdle = false;
  const info = currentInfo;
  invalidate(info);
  if (info) info.terminate();
}

async function hashWithRetry(params) {
  activeHashes++;
  let lastErr;
  try {
    for (let attempt = 0; attempt < 2; attempt++) {
      try {
        const info = await ensureWorker();
        return await info.post(params);
      } catch (e) {
        lastErr = e;
        if (!e || !e.retriable) throw e;
        // The worker died, timed out or was blocked. ensureWorker() spawns a
        // fresh one; give it exactly one more chance so a transient death is
        // invisible to the user, while a CSP block still fails fast.
        console.warn(
          '[KeePass] argon2 attempt ' + (attempt + 1) + ' failed; retrying on a fresh worker:',
          e.message
        );
      }
    }
    throw lastErr;
  } finally {
    activeHashes--;
    if (activeHashes === 0 && releaseWhenIdle) releaseArgon2();
  }
}

// Wire kdbxweb -> argon2 worker. Mirrors Tusk/services/keepassService.js:11.
export async function ensureArgon2Wired() {
  const kdbxweb = globalThis.kdbxweb;
  if (!kdbxweb) throw new Error('kdbxweb not loaded');
  if (ensureArgon2Wired._wired && currentInfo) return;
  // Spawn the worker now so CSP failures surface at unlock time with a
  // specific error rather than failing later inside kdbxweb.Kdbx.load.
  await ensureWorker();
  kdbxweb.CryptoEngine.setArgon2Impl(
    (password, salt, memory, iterations, length, parallelism, type, version) => {
      // argon2-browser 1.18 hardcodes Argon2 v0x13 in its WASM call and
      // ignores params.version, so a KDBX4 header asking for v0x10 would
      // silently derive the wrong key. Fail loudly instead.
      if (version !== undefined && version !== 0x13) {
        return Promise.reject(new Error(
          'Unsupported Argon2 version 0x' + Number(version).toString(16) +
          ': the bundled argon2-browser only implements 0x13.'
        ));
      }
      return hashWithRetry({
        pass: new Uint8Array(password),
        salt: new Uint8Array(salt),
        time: iterations,
        mem: memory,
        hashLen: length,
        parallelism,
        type,
        version,
      });
    }
  );
  ensureArgon2Wired._wired = true;
}
