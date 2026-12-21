# Design decisions

A chronological log of the non-obvious architectural / security decisions
made for this userscript, with the alternatives that were considered and
the reason each was chosen. Read `ARCHITECTURE.md` for *what* the system
looks like; this file is *why*.

When you change one of these, leave the old entry and append a new one
referencing it. Future agents and humans will thank you.

---

## D-001 — Single self-contained userscript over WebExtension

**Choice.** Ship as one Tampermonkey userscript file rather than a real
browser extension.

**Alternatives.**

- Repackage / fork Tusk as a Chrome extension.
- Custom WebExtension built from scratch.

**Reasons.**

- The original brief explicitly asked for a Tampermonkey userscript.
- Userscripts are simpler to install, share, and audit (one file).
- Tampermonkey grants (`GM_xmlhttpRequest`, `GM_setValue`, etc.) cover
  every network and storage need.

---

## D-002 — KDBX3 + KDBX4 with Argon2 (instead of KDBX3-only)

**Choice.** Support both KDBX3 (AES-KDF) and KDBX4 (Argon2 KDF). Argon2 is
mandatory for any modern KeePass database.

**Alternatives.**

- KDBX3-only (smaller bundle, no Argon2 at all).
- WASM Argon2 (`argon2-browser`).

**Reasons.**

- Modern KeePass defaults to KDBX4 with Argon2; KDBX3-only would alienate
  most users.
- "Pure-JS Argon2 is 5–10× slower" was the original objection. Measured in
  headless Chrome with @noble/hashes it is **1.7×** slower than
  argon2-browser's WASM (278 ms vs 161 ms at 64 MiB / t=2; 1705 ms vs 850 ms
  at 256 MiB / t=3 / p=2). Both are imperceptible for an unlock, so the
  trade-off in D-010 is worth taking.

**Implementation.** `@noble/hashes` 2.4.0 (pure JS, no WASM) — see D-010.
Supersedes `argon2-browser` 1.18.0, which was unmaintained, 45 KB, needed
`'wasm-unsafe-eval'`, and silently computed Argon2 **v0x13** for databases
asking for the legacy **v0x10**.

---

## D-003 — Everything inlined (no CDN @require)

**Choice.** Every dependency is bundled into the final userscript at build
time: `@noble/hashes` (Argon2), `kdbxweb`, and our own source. The installed
script has **no** `@require` and makes no third-party requests, ever.

**Alternatives.**

- `@require https://cdn.jsdelivr.net/npm/kdbxweb@…` — what we used until
  v0.5.0. Relies on a CDN at install/update time, and on Tampermonkey's
  `@require` cache behaving.
- `@resource` + `GM_getResourceText` — same CDN dependency.

**Reasons.**

- Self-host requirement from the original brief: minimise runtime
  third-party dependencies.
- One file is easier to audit, pin and ship; an update is atomic instead of
  "userscript + whatever jsdelivr served".
- Removes a supply-chain path: a compromised CDN response could no longer
  swap out the crypto library.

**Trade-off — and why it is smaller than it looks.** The script is ~254 KB, of
which 136 KB is minified kdbxweb. Two things make that a *smaller* per-page
payload than what came before:

- Tampermonkey prepends `@require`'d code to the userscript on **every**
  injection, so before v0.5.0 each page parsed ~118 KB of our script *plus*
  the 314 KB unminified `kdbxweb.js` from the CDN — ~432 KB in total. The
  bundled script is ~254 KB, because bundling let us minify kdbxweb
  (322 KB → 136 KB).
- Measured parse + execute of the whole file in headless Chrome: **~2.4 ms**
  median, i.e. a seventh of one 16.7 ms frame. Fully minifying everything
  would only buy ~0.3 ms more (209 KB, ~2.1 ms), so it is not worth losing
  the readable installed script.

**Keeping kdbxweb minified.** v0.5.0 got this wrong: it pre-built kdbxweb
minified and handed it to the main esbuild pass, which re-printed it
unminified (136 KB → ~225 KB, 15 newlines → 5595). v0.5.1 splices the
minified IIFE in verbatim through a placeholder
(`src/shims/kdbxweb-module.js`), the same trick used for the Worker payload.

If size ever matters more than self-containment, the escape hatch is to
re-introduce a single `@require` for kdbxweb — `@require`ing
`kdbxweb.min.js` instead of `kdbxweb.js` would land at roughly the same
per-page size as today, just with the CDN dependency back.

**kdbxweb's Node externals.** Its UMD build `require`s Node's `crypto` and
`@xmldom/xmldom`. Both are used only in fallbacks that cannot run in a
browser (no `crypto.subtle` / no native `DOMParser`), so `build.mjs` aliases
them to shims in `src/shims/` that throw with an explanatory message if they
are ever reached. See `src/shims/node-crypto.cjs` and `src/shims/xmldom.cjs`.

---

## D-004 — Clipboard-only credential delivery

**Choice.** Use `GM_setClipboard` exclusively. No DOM injection of
credentials into form fields.

**Alternatives.**

- Tusk-style autofill via `inject.js` and identifyPasswordFields().
- Hybrid (clipboard + opt-in autofill button).

**Reasons.**

- Smaller attack surface: no script ever runs in the host page's main
  world.
- Phishing risk is reduced (we never type into a page that pretends to be
  another).
- Trade-off: slightly less convenient than autofill.

**Trade-off.** `cfg.clipboardClearSeconds` (default 20s) overwrites the
clipboard to mitigate exposure.

---

## D-005 — Cross-tab session: GM_setValue (not BroadcastChannel)

**Choice.** Persist the master password in `GM_setValue` and notify other
tabs via `GM_addValueChangeListener`. The original implementation used
`BroadcastChannel`.

**Why we changed.** `BroadcastChannel` is **same-origin only**. With the
userscript matching `*://*/*`, virtually every browsing session involves
multiple origins, so unlocking on tab A (origin X) didn't propagate to
tab B (origin Y). Users got prompted again on every new origin — bad UX.

`GM_addValueChangeListener` is delivered to every tab/origin running the
same userscript. This is the only mechanism we found that is genuinely
cross-origin within a userscript context.

**Trade-off.** `GM_setValue` is disk-backed, so the master password sits
on disk while unlocked. Mitigated by:

- Idle auto-lock (`cfg.idleLockMinutes`, default 15).
- Manual Lock button + menu command.
- Reset button clears everything.
- Two-stage AES wrap means an attacker still needs the master password
  *and* the AES blob, both of which are in GM storage; this is *not* a
  meaningful security win against a local attacker but is a clean format.

The user explicitly accepted this trade-off. If reverting, see
`session.js` git history for the BroadcastChannel-only variant.

**Files.** `src/session.js`, `src/storage.js` (`onValueChange`),
`src/metadata.txt` (added `GM_addValueChangeListener` /
`GM_removeValueChangeListener` grants).

---

## D-006 — Lazy decryption (Argon2 only on user-initiated unlock)

**Choice.** Tabs do not run Argon2 at page load. Decryption happens only
when the user actually opens the panel.

**Why we changed.** The first cross-tab implementation eagerly adopted
the shared password on bootstrap, calling Argon2 on every tab open.
Argon2 KDBX4 unlocks take 0.5–3 s of single-threaded CPU plus ~64 MB
allocation. Doing this on every page load (the userscript runs on
`*://*/*`) caused visible jank, battery drain, and tons of pointless work
for tabs that never use KeePass.

**Implementation.** `session.js` no longer takes an
`onSharedPasswordChange` callback. The value-change listener emits a
`shared-password-available` event but does not decrypt. `panel.openPanel()`
inspects the state on user invocation:

- Already unlocked in this tab → list view.
- Shared password exists but no entries here → `unlocking` view, kicks
  off `adoptAndDecrypt()`.
- No shared password → unlock prompt.

Combined with D-009 below, the panel-open path is now `~50–150 ms` of
PBKDF2 + AES-GCM in steady state.

---

## D-007 — Argon2 in a Web Worker (not eval / new Function)

**Choice.** Spawn the Argon2 implementation in a dedicated Web Worker via
`Worker(URL.createObjectURL(new Blob([src])))`. Register a Trusted Types
policy named `keepass-userscript-argon2` to vouch for the blob URL.

**Why we changed.** Earlier iterations used `(0, eval)(argon2Source)` and
later `new Function(...)` to evaluate the UMD inside the userscript
sandbox. Both forms require `unsafe-eval` in the page CSP. Strict sites
(github.com, google.com, …) block this:

> Adoption failed: Evaluating a string as JavaScript violates the
> following Content Security Policy directive because 'unsafe-eval' is
> not an allowed source of script.

Some sites also enforce Trusted Types, which gates the Worker URL
parameter as a `TrustedScriptURL` sink.

Workers run with their own CSP context (worker-src + the worker's own
inherited CSP for blob:), so they sidestep `unsafe-eval`. The TT policy
covers the URL pass-through.

**Failure classification (v0.3.0).** The ways the Worker can fail were
verified against headless Chrome:

| Page CSP | What Chrome does | Handling |
| --- | --- | --- |
| no `blob:` in `worker-src` | `new Worker()` succeeds, then an `error` event with an **empty message** | Correlate with the document's `securitypolicyviolation` event and name the directive. Previously this surfaced as the useless "Argon2 worker crashed". |
| `worker-src blob:` but no `'wasm-unsafe-eval'` in `script-src` | Worker starts, emscripten aborts inside an unhandled promise rejection, **nothing** reaches the main thread | Forward worker-side `unhandledrejection` as a `fatal` message. Previously the unlock hung on the spinner forever. **Row removed in v0.4.0** — D-010 drops WASM, so this class of failure no longer exists. |
| Trusted Types refuses the blob URL | `new Worker()` throws | Already handled. |

Also: a 120 s per-request timeout (hung worker is killed and replaced), one
automatic respawn + retry per request so a transient death is invisible, and
`messageerror` now rejects instead of leaving the request pending.

**Memory.** The worker is terminated as soon as no hash is in flight
(`releaseArgon2()`, called from `decryptKdbx`'s `finally` and on `pagehide`)
so a tab that has unlocked doesn't hold the working memory until it closes.
The in-flight counter is incremented synchronously when kdbxweb calls the
impl — counting inside `post()` would leave a window where a release kills a
worker a request is about to use.

**Files.** `src/argon2-loader.js`.

**Superseded in part by D-010.** A site that forbids `worker-src blob:` no
longer blocks the first unlock: v0.4.0 hashes on the main thread instead.

---

## D-008 — No runtime fetch for crypto

Superseded by D-010: there is no WASM any more, so there is nothing to fetch
or instantiate. The property this decision protected still holds — the
userscript makes **zero** network requests at runtime for crypto — because
@noble/hashes is bundled into both the main bundle and the worker payload at
build time.

---

## D-010 — @noble/hashes instead of argon2-browser, plus a main-thread fallback

**Choice.** Replace `argon2-browser` 1.18.0 with `@noble/hashes` 2.4.0
(pure JS, no WASM), and fall back to hashing on the main thread when the
page will not allow a `blob:` Worker.

**Why we changed.** Three problems with argon2-browser, all confirmed:

1. **It silently ignores the Argon2 version.** Its `hash()` hardcodes
   `_argon2_hash_ext(…, 19)`, so a KDBX4 whose header asks for legacy
   **v0x10** derives the wrong key. Verified against the reference C
   implementation: for identical inputs the bundle returns the v0x13 hash,
   and a real v0x10 KDBX4 fixture fails to open with `Error InvalidKey`.
2. **WASM needs `'wasm-unsafe-eval'`** in the page's `script-src`, and a
   `blob:` Worker inherits the creator's CSP. On those sites the worker
   started and then died in an unhandled rejection with nothing reported —
   an unlock that hung forever (D-007).
3. **Unmaintained and bigger.** Last release 1.18.0; 45 KB of vendored
   minified WASM glue versus 14 KB for the noble worker payload.

**Verification.** 12/12 vectors from the reference C implementation
(`phc-winner-argon2`, cross-checked against Node's `crypto.argon2` for
v0x13): 3 types × 2 versions, plus p=2, dkLen=64 and the minimum m=8.
End-to-end in headless Chrome with real KDBX4 fixtures: both v0x13 and
v0x10 open, on a permissive page and on a page whose CSP forbids
`worker-src blob:`.

**Cost.** Measured in headless Chrome: 278 ms vs 161 ms at 64 MiB / t=2,
1705 ms vs 850 ms at 256 MiB / t=3 / p=2. The bundle carries two copies of
noble (worker payload + main-thread fallback), so total size is unchanged at
~118 KB.

**Main-thread fallback.** When the Worker cannot run at all (CSP blocks
`worker-src blob:`, or Trusted Types refuses the URL), we hash on the main
thread instead. That turns "cannot unlock on this site" into "the page
freezes for the duration of the hash" — 288 ms for a default 64 MiB
database, ~1.7 s for a heavy one. Chosen over the async variant of noble
deliberately: `argon2idAsync` yields via `scheduler.yield()`, which renders
2–3 frames but **starves every timer** (measured: 0 timer callbacks during a
300 ms hash), so it is strictly worse than a clean short freeze.

Fallback rules:

- Worker unavailable (construction throws, or `error` event with no message
  = CSP-blocked script) → main thread immediately, no respawn.
- Worker dies / fatals once → retry on a fresh Worker; if that fails too →
  main thread, and the page stops trying Workers for the rest of its life.
- Argon2-level error (bad parameters) → reported, never retried or fallen
  back on.
- Request timeout → reported, **not** fallen back on: a very expensive KDF
  would otherwise freeze the page for minutes.

**Files.** `src/argon2-loader.js`, `build.mjs`, `package.json`.

---

## D-009 — Two-stage decryption: Argon2 → re-wrap with AES-GCM cache

**Choice.** After the first successful Argon2 unlock anywhere, serialize
the decrypted entries to JSON and AES-GCM-encrypt them with a
PBKDF2-derived key (from the master password). Store this blob in
`cache.aesEntries`. Subsequent unlocks on any tab try the AES cache first
(Web Crypto only, ~50–150 ms, no CSP issues). Argon2 is the fallback.

**Why.** The user proposed it after observing that Argon2 fails on
strict-CSP sites (D-007). Two benefits:

1. **CSP compatibility.** AES-GCM via `crypto.subtle` is universally
   available. No `unsafe-eval`, no Trusted Types, no Worker required.
2. **Performance.** PBKDF2 (~50–150 ms) + AES-GCM (~1 ms) is an order of
   magnitude faster than Argon2 (1–3 s).

**Cache invalidation.** The AES blob stores `sourceSha256` of the KDBX
bytes that produced it. On adoption, we verify
`blob.sourceSha256 === cache.sha256`. Sync paths (`manualSync`, periodic
poll) call `clearAesCache()` whenever new bytes arrive. Self-healing:
the next Argon2 unlock anywhere repopulates the cache.

**Key derivation note.** Using the master password as the PBKDF2 input
means an attacker reading `GM_setValue` already has the password (D-005)
and trivially derives the AES key. The AES wrap is therefore *not* a
security boundary against that attacker; it is a format-cleanliness /
defense-in-depth measure. If we ever change D-005 to *not* persist the
master password, the AES key derivation should change too (random key
in GM, password used only to release it).

**Files.** `src/storage.js` (AES helpers, `cache.aesEntries` default),
`src/kdbx.js` (`serializeEntries` / `deserializeEntries`),
`src/main.js` (`populateAesCache`, `tryAesCacheAdoption`,
`clearAesCache`, all decrypt entry points wired).

---

## D-010 — Closed shadow DOM for the panel (not regular DOM)

**Choice.** `host.attachShadow({mode: 'closed'})`, with styles inlined as
a `<style>` inside the shadow root.

**Alternatives.**

- Regular DOM in document body.
- `mode: 'open'` shadow.
- iframe with `srcdoc`.

**Reasons.**

- Page CSS cannot leak into the panel (no surprise styling collisions).
- Page scripts cannot read panel contents via DOM traversal (closed
  shadow returns null from `host.shadowRoot`).
- iframe was overkill and would not solve scripted DOM-traversal attacks
  (they could observe the iframe's events).

**Note.** `GM_addStyle` is *not* used because it injects styles into the
host page's stylesheet, which would leak our class names. Styles are
loaded as text via esbuild's `text` loader and inserted into the shadow.

---

## D-011 — Single configured database, no keyfile

**Choice.** One KDBX URL at a time, password-only unlock.

**Alternatives.**

- Multiple databases (Tusk-style ManageDatabases).
- Keyfile support.

**Reasons.**

- Original brief: "single database URL", "no keyfile".
- The architecture has many places that assume one database (storage
  keys, AES cache scope, leader-elected polling, sha256 invalidation).
  Multi-database would require namespacing all of those.

**If you want to add multi-DB.** Promote every `cache.*` and
`session.*` key to `db:<id>:cache.*` etc., and pick the active id from
the panel. The session protocol becomes per-database. Probably 1–2 days
of careful work.

---

## D-012 — `@match *://*/*` with menu commands as the canonical entry point

**Choice.** Run on every page, but do nothing visible until the user
invokes the panel through the Tampermonkey menu or hotkey.

**Alternatives.**

- Allowlist matched domains.
- Single-page panel hosted at a known URL.

**Reasons.**

- Convenience: KeePass should be available everywhere without per-site
  setup.
- The lazy-decrypt design (D-006) keeps the cost of running on every
  page near zero.
- A single-page panel would prevent in-context URL ranking
  (which uses `window.location` to score entries).

**Trade-off.** Tampermonkey shows the script in its menu on every site;
this is mildly noisy but unavoidable.

---

## D-013 — Auto Basic auth for Nextcloud public-share URLs

**Choice.** Detect URLs of the form `…/public.php/dav/files/<token>` and
inject `Authorization: Basic base64(<token>:)`.

**Why.** Without this, Nextcloud public WebDAV returns an HTML login
page. The first failure user actually hit was on a Nextcloud share. The
detection is unambiguous (no false positives for non-Nextcloud URLs).

**Files.** `src/sync.js` (`detectNextcloudAuth`, `buildAuth`).

**User-facing.** Settings has explicit `cfg.basicUser` / `cfg.basicPassword`
fields that override auto-detection — useful for password-protected
shares or unrelated WebDAV hosts.

---

## D-014 — Self-healing cache for non-KDBX responses

**Choice.** `looksLikeKdbx(buffer)` (magic bytes `03 D9 A2 9A`) is checked:

- After every sync (rejects HTML/JSON responses with a clear error).
- Before every decrypt (forces a re-fetch if the cached blob isn't a
  KDBX, e.g. left over from a pre-fix download of an HTML login page).

Plus `bufferPreview(buffer, 48)` shows hex+ASCII of the first 48 bytes in
error messages.

This was added after diagnosing a `BadSignature` error during the
Nextcloud incident.

---

## D-015 — Worker-based Argon2 also wraps `kdbxweb.CryptoEngine.setArgon2Impl`

The worker's `argon2.hash(params)` is exposed via a `postMessage` round-
trip in `argon2-loader.js` and wired into kdbxweb. Returns a `Uint8Array`
which is structured-cloned (a copy) when posted back to the main thread —
the main thread never has access to the worker's heap.

The `setArgon2Impl` shape is preserved exactly as in
`Tusk/services/keepassService.js:11` so kdbxweb's expectations are met.

---

## D-016 — One AES policy: PBKDF2 200 000 iterations, AES-GCM-256

**Numbers.**

- PBKDF2: SHA-256, 200 000 iterations, 16-byte random salt per encryption.
- AES: AES-GCM-256, 12-byte random IV per encryption.

**Reasons.** OWASP 2023 minimum recommendation for PBKDF2-SHA256 is
600 000, but in our environment the key is derived per panel-open and
takes ~50–150 ms; raising iterations would push that to ~500 ms+ and
hurt UX. The threat model does not benefit from more iterations because
the password is already in `GM_setValue` (D-005); the PBKDF2 work factor
exists to slow down dictionary attacks against an offline copy of the
AES blob, which is not the primary risk.

If D-005 ever flips back to no-persist, raise iterations to 600 000.

---

## D-017 — Leader election via GM_setValue heartbeats

**Choice.** Each tab writes `{tabId, ts}` into `leader.heartbeats` every
15 s. Leader = lowest tabId with a heartbeat in the last 45 s.

**Why.** Periodic sync should run in only one tab to avoid hammering the
KDBX URL. Leader election needs to be cross-origin, so
`BroadcastChannel`-based election was unworkable (D-005 reasoning).

**Failure mode.** Brief overlaps of two leaders (during election churn)
cause the server to receive 2 conditional GETs instead of 1 — harmless;
both will be 304 in the common case.

---

## D-018 — Bounded waits and diagnostics on the unlock path

**Choice.** Every await that can block during unlock/adoption is wrapped in a
labelled timeout, the Argon2 worker must prove it started before its first
request, and the panel shows a live "step + elapsed" line while it waits.

**Why.** v0.5.x could sit on "Adopting unlocked session from another tab…"
indefinitely. Two independent bugs:

1. `startAdoption()` returned early when an attempt was already in flight,
   after setting the view to `unlocking` — so the spinner was left up with no
   promise and no watchdog attached, and one stuck attempt blocked every
   later one. "Cancel" only hid the view; the attempt kept running.
2. A worker that is blocked *silently* — no `error` event at all, which CSP
   does not always produce — cost two full 120 s request timeouts before
   anything happened, and then failed without saying why.

**What we added.**

- **Worker startup handshake.** The worker posts `{type:'ready'}` as soon as
  its script evaluates. No hello within 3 s ⇒ treat it as unavailable and use
  the main thread. This is the piece that makes timeouts workable: it
  separates "the worker is blocked" from "the hash is slow", which no single
  timeout value can do.
- **Per-request timeout after the handshake** (60 s), one retry on a fresh
  worker.
- **Step timeouts in `main.js`**: AES cache 15 s, download 90 s, decrypt
  180 s — each raising `Timed out after Ns while <step>`.
- **A progress marker** (`src/progress.js`): `aes-cache`, `download`,
  `decrypt`, `argon2-worker`, `argon2-main`, `kdbx-load`, so any failure
  names the last step it reached.
- **Panel**: live step + elapsed line, a hint after 10 s, likely causes after
  30 s, a 300 s safety-net watchdog, and Cancel now *abandons* the attempt
  instead of just hiding it. The manual unlock form gets the same progress
  line and the same "last step" suffix on errors.

**Deliberately not done.** No main-thread fallback on timeout — an expensive
KDF would then freeze the page for minutes. No whole-flow timeout below the
step level, so a legitimately slow unlock is never killed.

**Verified.** 13/13 loader tests (including a worker that never says hello).
End-to-end on the shipped script, driving the real panel: adoption with a
silently blocked worker now completes in ~4 s instead of 240 s + an error;
CSP-blocked in ~1.6 s; and a WebCrypto call that never settles produces
"Timed out after 180s while decrypting the database. Last step: loading the
KDBX with kdbxweb (started 180s ago)." instead of an endless spinner.
