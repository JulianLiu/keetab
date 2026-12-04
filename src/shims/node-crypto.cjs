// Stand-in for Node's `crypto` module, which kdbxweb's UMD build requires as
// an external. kdbxweb only touches it in fallbacks for environments without
// `crypto.subtle` (createHash/createHmac/createCipheriv/randomBytes), and
// KeeTab refuses to run outside a secure context — so in a browser these are
// unreachable. Failing loudly beats silently shipping a Node polyfill.
//
// Aliased in build.mjs; never imported by our own source.
function unavailable(name) {
  return function () {
    throw new Error(
      'kdbxweb: crypto.' + name + '() is a Node-only fallback and is not ' +
      'available in the browser. KeeTab requires a secure context (HTTPS or ' +
      'localhost) so that crypto.subtle exists.'
    );
  };
}

module.exports = {
  createHash: unavailable('createHash'),
  createHmac: unavailable('createHmac'),
  createCipheriv: unavailable('createCipheriv'),
  createDecipheriv: unavailable('createDecipheriv'),
  randomBytes: unavailable('randomBytes'),
};
