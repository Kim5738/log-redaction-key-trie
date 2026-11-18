/**
 * Public entry point for log-redaction-key-trie.
 *
 * Only the redaction engine and a couple of tiny helpers are exported; the
 * automaton internals stay private so the surface area stays small.
 */
export { Redactor, REDACTED } from './core.js';
