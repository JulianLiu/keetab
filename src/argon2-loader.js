// Argon2 for kdbxweb, in a dedicated Worker where possible.
//
// Why not `eval` / `new Function`: those are blocked on sites with strict CSP
// (`unsafe-eval`) or Trusted Types (github.com, google.com, …), and
// Tampermonkey's userscript sandbox does NOT reliably escape those policies on
// Chromium. A Worker spawned from a `blob:` URL is the canonical escape hatch.
//
// Why not WASM: argon2-browser's WASM needs `'wasm-unsafe-eval'` in the page's
// `script-src`, and a blob: Worker inherits the creator's CSP — so on a large
// share of real sites the worker starts and then dies inside an unhandled
// rejection with nothing reported to the main thread. @noble/hashes is pure
// JS, so the only CSP requirement left is `worker-src blob:`.
//
// So we:
//   * Build a Worker source = @noble/hashes argon2 (IIFE, inlined at build
//     time) + a postMessage hash handler.
//   * Spawn it via Blob → URL.createObjectURL → Worker, registering a tiny
//     Trusted Types policy for the URL when the page demands one.
//   * If the Worker cannot run here at all (CSP / Trusted Types), hash on the
//     main thread instead. That trades a brief page freeze for an unlock that
//     actually works; it is the only way to open a database on a site that
//     forbids `worker-src blob:`.
//   * Terminate the Worker as soon as no hash is in flight, so tabs don't hold
//     its working memory until they close.
//
// Failure modes handled (all verified against headless Chrome):
//   1. CSP forbids `worker-src blob:` — `new Worker()` *succeeds*, then an
//      `error` event arrives with an empty message. Classified via the
//      document's `securitypolicyviolation` report, then main-thread fallback.
//   2. Trusted Types refuses the blob URL — `new Worker()` throws. Same
//      fallback.
//   3. Worker dies / is killed / never answers — one retry on a fresh Worker,
//      then a request timeout so the unlock can never hang forever.

// __ARGON2_WORKER_JS__ is replaced at build time with a JSON-encoded string
// holding an IIFE bundle of @noble/hashes' argon2 (global `nobleArgon2`).
const ARGON2_WORKER_JS = '__ARGON2_WORKER_JS__';

// Imported statically so the main-thread fallback needs no eval and no
// network; the worker gets its own copy inlined by build.mjs.
import { argon2d, argon2i, argon2id } from '@noble/hashes/argon2.js';
import kdbxweb from 'kdbxweb';
import { setStep, getStep } from './progress.js';

const mainThreadArgon2 = { argon2d, argon2i, argon2id };

// Per-request ceiling, applied only once the worker has said hello. A worker
// that never answers after that is hung or was killed by the browser.
const REQUEST_TIMEOUT_MS = 60_000;

// How long the worker has to prove it started. A CSP-blocked or Trusted-Types
// -blocked worker usually fires an `error` event, but not always — some
// configurations leave it silently dead. Without this handshake such a page
// would sit on the spinner for two full request timeouts before falling back.
const WORKER_READY_TIMEOUT_MS = 3_000;

// How long a `securitypolicyviolation` report stays usable for attribution.
const CSP_ATTRIBUTION_MS = 5_000;

// kdbxweb passes Argon2 type as a number (0=d, 1=i, 2=id).
const ARGON2_TYPES = { 0: 'argon2d', 1: 'argon2i', 2: 'argon2id' };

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
// Sticky: once this page has proven a blob: Worker is impossible, don't keep
// spawning (and violating CSP) on every later unlock.
let workerUnavailable = false;

// Errors that mean "the worker plumbing failed", as opposed to Argon2 itself
// rejecting the parameters.
//   retriable    — worth one more attempt on a freshly spawned worker
//   unavailable  — a worker cannot run on this page at all; skip the retry and
//                  fall back to the main thread immediately
//   timeout      — the worker was alive but silent. Do NOT fall back: it may
//                  simply be a very expensive KDF, and repeating it on the main
//                  thread would freeze the page for minutes.
class WorkerFailure extends Error {
  constructor(message, { unavailable = false, timeout = false } = {}) {
    super(message);
    this.name = 'WorkerFailure';
    this.retriable = true;
    this.unavailable = unavailable;
    this.timeout = timeout;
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
      '). Argon2 needs "worker-src blob:".'
    );
  }
  return (
    'Argon2 worker failed to start and the browser reported no reason. This ' +
    'page\'s CSP most likely forbids "worker-src blob:" (or Trusted Types ' +
    'rejected the blob URL).'
  );
}

// @noble/hashes budgets memory in bytes and defaults to 1 GiB; give it headroom
// above what the KDF parameters ask for, capped at what it accepts (< 2^32).
function maxmemFor(memKib) {
  return Math.min(0xffffffff, Math.max(1 << 30, memKib * 1024 * 2));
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

  // Worker source: noble argon2 IIFE (sets self.nobleArgon2) + message router.
  // The handler is deliberately synchronous — this is a worker, blocking it is
  // the point. `unhandledrejection` is forwarded as a safety net so a worker
  // that dies asynchronously can never leave the main thread waiting.
  const handler =
    ';self.addEventListener("message",function(e){' +
    'var d=e.data;' +
    'if(!d||d.type!=="hash")return;' +
    'try{' +
    'var T={0:"argon2d",1:"argon2i",2:"argon2id"};' +
    'var f=self.nobleArgon2[T[d.params.type]];' +
    'if(!f)throw new Error("unknown argon2 type "+d.params.type);' +
    'var h=f(d.params.pass,d.params.salt,{' +
    't:d.params.time,m:d.params.mem,p:d.params.parallelism,' +
    'dkLen:d.params.hashLen,version:d.params.version,maxmem:d.params.maxmem' +
    '});' +
    'self.postMessage({id:d.id,hash:h});' +
    '}catch(err){' +
    'self.postMessage({id:d.id,error:String((err&&err.message)||err)});' +
    '}' +
    '});' +
    'self.addEventListener("unhandledrejection",function(e){' +
    'self.postMessage({type:"fatal",error:String((e.reason&&e.reason.message)||e.reason||"unhandled rejection")});' +
    '});' +
    // Handshake: proves the worker script actually evaluated, so the main
    // thread can tell "blocked" from "still hashing".
    'self.postMessage({type:"ready"});';

  const wrapperSrc = ARGON2_WORKER_JS + handler;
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
    throw new WorkerFailure(
      'Cannot start the Argon2 worker. This page\'s CSP likely forbids ' +
      '"worker-src blob:" or Trusted Types blocks blob: script URLs. (' +
      (e && e.message || e) + ')',
      { unavailable: true }
    );
  }

  const pending = new Map();
  let nextId = 1;
  let dead = false;
  let deadReason = null;
  let info = null;

  // Startup handshake: the worker posts {type:'ready'} as soon as its script
  // has evaluated. No hello within WORKER_READY_TIMEOUT_MS means it never
  // started, which is a different failure from "the hash is slow".
  let readyState = 'pending';
  let readyResolve = null;
  let readyReject = null;
  const readyPromise = new Promise((resolve, reject) => {
    readyResolve = resolve;
    readyReject = reject;
  });
  // Nothing may be awaiting the handshake yet (ensureWorker() spawns lazily),
  // so make sure a rejection here can never become an unhandled rejection.
  readyPromise.catch(() => {});
  let readyTimer = setTimeout(() => {
    if (readyState !== 'pending') return;
    readyState = 'failed';
    const err = new WorkerFailure(
      'The Argon2 worker never started (no response within ' +
      Math.round(WORKER_READY_TIMEOUT_MS / 1000) + 's). This page most likely ' +
      'blocks "worker-src blob:" or Trusted Types refused the blob URL.',
      { unavailable: true }
    );
    readyReject(err);
    die(err);
  }, WORKER_READY_TIMEOUT_MS);

  function die(reason) {
    if (dead) return;
    dead = true;
    deadReason = reason;
    if (readyTimer !== null) {
      clearTimeout(readyTimer);
      readyTimer = null;
    }
    if (readyState === 'pending') {
      readyState = 'failed';
      readyReject(reason);
    }
    const inFlight = Array.from(pending.values());
    pending.clear();
    // Drop the cached promise so the next request spawns a fresh worker.
    invalidate(info);
    for (const cb of inFlight) cb.reject(reason);
  }

  worker.addEventListener('message', (e) => {
    const data = e.data || {};
    if (data.type === 'ready') {
      if (readyState === 'pending') {
        readyState = 'ready';
        if (readyTimer !== null) {
          clearTimeout(readyTimer);
          readyTimer = null;
        }
        readyResolve();
      }
      return;
    }
    if (data.type === 'fatal') {
      // The worker ran but something async blew up. Retry once on a fresh
      // worker before giving up on workers altogether.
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
    // No message means the worker *script* never loaded — i.e. CSP blocked it,
    // so respawning would fail identically. A message means it ran and threw.
    die(new WorkerFailure(describeWorkerError(e), { unavailable: !(e && e.message) }));
  });

  // A message that cannot be deserialized cannot be matched to a pending id,
  // so those requests would hang. Treat it as fatal; the respawn covers us.
  worker.addEventListener('messageerror', (e) => {
    console.error('[KeePass] argon2 messageerror', e);
    die(new WorkerFailure('Argon2 worker sent a message the browser could not deserialize'));
  });

  function post(params) {
    if (dead) {
      return Promise.reject(new WorkerFailure(
        deadReason ? deadReason.message : 'Argon2 worker is not running',
        { unavailable: deadReason ? deadReason.unavailable : true }
      ));
    }
    const id = nextId++;
    // Wait for the handshake first, so a worker that never started fails in
    // ~3s instead of burning a full request timeout.
    return readyPromise.then(() => {
      if (dead) {
        throw new WorkerFailure(
          deadReason ? deadReason.message : 'Argon2 worker is not running',
          { unavailable: deadReason ? deadReason.unavailable : true }
        );
      }
      return new Promise((resolve, reject) => {
        // A worker that never answers is either dead or hung; kill it so the
        // retry runs on a fresh one instead of waiting another full timeout.
        const timer = setTimeout(() => {
          die(new WorkerFailure(
            'Argon2 (worker) did not respond within ' +
            Math.round(REQUEST_TIMEOUT_MS / 1000) +
            's. It was most likely killed by the browser.',
            { timeout: true }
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

// Free the worker (and its working memory) as soon as no hash is in flight.
// Called after every unlock so tabs don't sit on tens of MB until they close.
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

// Main-thread path, used when a blob: Worker is impossible on this page.
// Synchronous on purpose: the async variant of @noble/hashes yields via
// `scheduler.yield()`, which lets a couple of frames render but starves every
// timer — measurably worse than a clean, short freeze.
function hashOnMainThread(params) {
  const name = ARGON2_TYPES[params.type];
  const fn = name && mainThreadArgon2[name];
  if (!fn) throw new Error('Unknown Argon2 type: ' + params.type);
  const outer = getStep().step;
  setStep('argon2-main');
  try {
    return fn(params.pass, params.salt, {
      t: params.time,
      m: params.mem,
      p: params.parallelism,
      dkLen: params.hashLen,
      version: params.version,
      maxmem: params.maxmem,
    });
  } finally {
    // Hand the marker back, so a later failure names the step that was
    // actually waiting (kdbxweb's AES import, say) rather than Argon2.
    setStep(outer);
  }
}

async function hashInWorker(params) {
  let lastErr;
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const info = await ensureWorker();
      const outer = getStep().step;
      setStep('argon2-worker');
      try {
        return await info.post(params);
      } finally {
        setStep(outer);
      }
    } catch (e) {
      lastErr = e;
      if (!e || !e.retriable) throw e;
      // A worker simply cannot run here — respawning would fail identically.
      if (e.unavailable) throw e;
      console.warn(
        '[KeePass] argon2 attempt ' + (attempt + 1) + ' failed; retrying on a fresh worker:',
        e.message
      );
    }
  }
  throw lastErr;
}

async function hash(params) {
  activeHashes++;
  try {
    if (workerUnavailable) return hashOnMainThread(params);
    try {
      return await hashInWorker(params);
    } catch (e) {
      // Argon2 itself rejected the parameters, or the worker was merely slow:
      // neither is a reason to freeze the page on the main thread.
      if (!e || !e.retriable || e.timeout) throw e;
      workerUnavailable = true;
      console.warn(
        '[KeePass] Argon2 worker unavailable on this page; hashing on the main ' +
        'thread instead (the page will freeze briefly): ' + e.message
      );
      return hashOnMainThread(params);
    }
  } finally {
    activeHashes--;
    if (activeHashes === 0 && releaseWhenIdle) releaseArgon2();
  }
}

// Wire kdbxweb -> argon2. Mirrors Tusk/services/keepassService.js:11.
// kdbxweb 2.1.1 calls this as
//   argon2(password, salt, memoryKiB, iterations, hashLength, parallelism, type, version)
export async function ensureArgon2Wired() {
  if (ensureArgon2Wired._wired) return;
  kdbxweb.CryptoEngine.setArgon2Impl(
    (password, salt, memory, iterations, length, parallelism, type, version) => {
      return hash({
        pass: new Uint8Array(password),
        salt: new Uint8Array(salt),
        time: iterations,
        mem: memory,
        hashLen: length,
        parallelism,
        type,
        version,
        maxmem: maxmemFor(memory),
      });
    }
  );
  ensureArgon2Wired._wired = true;
}
