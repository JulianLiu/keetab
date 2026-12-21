// Bounded waits with a labelled error, so a blocked call surfaces as a
// diagnostic instead of hanging forever.

export class StepTimeout extends Error {
  constructor(label, ms) {
    super('Timed out after ' + Math.round(ms / 1000) + 's while ' + label + '.');
    this.name = 'StepTimeout';
    this.step = label;
    this.timeoutMs = ms;
  }
}

// Race `promise` against a timer. The losing promise is left running (we
// cannot cancel a WebCrypto or worker call) but its rejection is swallowed so
// it can never surface as an unhandled rejection.
export function withTimeout(promise, ms, label) {
  let timer = null;
  const guarded = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new StepTimeout(label, ms)), ms);
  });
  Promise.resolve(promise).catch(() => {});
  return Promise.race([promise, guarded]).finally(() => {
    if (timer !== null) clearTimeout(timer);
  });
}
