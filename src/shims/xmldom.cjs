// Stand-in for `@xmldom/xmldom`, which kdbxweb's UMD build requires as an
// external. kdbxweb only uses it when `globalThis.DOMParser` is missing
// (see its createDOMParser), which is never the case in a browser.
//
// Aliased in build.mjs; never imported by our own source.
module.exports = {
  DOMParser: function () {
    throw new Error(
      'kdbxweb: @xmldom/xmldom is not bundled. A native DOMParser is ' +
      'required, which every supported browser provides.'
    );
  },
};
