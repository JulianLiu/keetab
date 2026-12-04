// Placeholder module for the bundled kdbxweb.
//
// build.mjs replaces the string literal below with the *minified* kdbxweb IIFE
// expression, so kdbxweb keeps its minified bytes verbatim. Letting esbuild
// bundle kdbxweb normally does not work: the main build runs with
// `minify: false` (so the installed script stays readable), and esbuild
// re-prints every module it bundles — which inflated kdbxweb from 136 KB to
// ~225 KB of whitespace and long identifiers.
export default '__KDBXWEB_MODULE__';
