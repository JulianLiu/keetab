// One "what is this tab doing right now" marker, used to build a diagnostic
// message when an unlock or an adoption fails or times out. Only one flow is
// meaningfully in flight per tab, so a single marker is enough.

const STEP_TEXT = {
  idle: 'nothing in progress',
  'aes-cache': 'reading the AES-GCM entry cache',
  download: 'downloading the database',
  decrypt: 'decrypting the database',
  'argon2-worker': 'deriving the key with Argon2 in a Web Worker',
  'argon2-main': 'deriving the key with Argon2 on the main thread',
  'kdbx-load': 'loading the KDBX with kdbxweb',
  entries: 'walking the decrypted entries',
};

let current = { step: 'idle', since: Date.now() };

export function setStep(step) {
  current = { step, since: Date.now() };
}

export function getStep() {
  return current;
}

export function describeStep(step) {
  return STEP_TEXT[step] || step;
}

// "deriving the key with Argon2 in a Web Worker (started 12s ago)"
export function describeCurrentStep(now = Date.now()) {
  const ageS = Math.max(0, Math.round((now - current.since) / 1000));
  return describeStep(current.step) + ' (started ' + ageS + 's ago)';
}
