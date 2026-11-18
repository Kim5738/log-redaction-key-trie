/**
 * Log redaction driven by an Aho-Corasick automaton over sensitive key names.
 *
 * WHY Aho-Corasick: a log payload can contain many keys, and a redaction list
 * can contain many sensitive names. Scanning each key against every pattern is
 * O(keys * patterns). Building one automaton once and walking each key through
 * it is O(total key length), which matters when the redaction list is large.
 *
 * Interpretation decisions (see README):
 *   - Matching is case-insensitive by default, because log keys arrive as
 *     `authorization`, `Authorization`, `AUTHORIZATION`, and all three mean the
 *     same secret. Pass `{ caseSensitive: true }` to opt out.
 *   - A key is redacted if any pattern matches it as a substring, mirroring how
 *     real log keys are spelled (`user_password_hash` contains `password`).
 *   - Redaction replaces the value with the string '[REDACTED]'.
 */

export const REDACTED = '[REDACTED]';

/**
 * Node in the Aho-Corasick automaton.
 *
 * `next` is a plain object rather than a Map: keys are single characters and
 * object property lookup is fast enough, while a Map would allocate more for
 * the common small-alphabet case.
 */
class Node {
  constructor() {
    /** @type {Record<string, number>} */
    this.next = Object.create(null);
    /** @type {number} index of the failure link target */
    this.fail = 0;
    /** @type {boolean} true when a pattern ends here */
    this.terminal = false;
  }
}

/**
 * Build the goto/failure automaton for the given patterns.
 *
 * Patterns are normalized the same way keys are at scan time, so the caller
 * never has to think about case.
 *
 * @param {string[]} patterns
 * @param {boolean} caseSensitive
 * @returns {{nodes: Node[], root: number}}
 */
function buildAutomaton(patterns, caseSensitive) {
  const nodes = [new Node()];

  const normalize = (s) => (caseSensitive ? s : s.toLowerCase());

  for (const raw of patterns) {
    const pattern = normalize(String(raw));
    if (pattern.length === 0) {
      // An empty pattern would make every key match. Reject it loudly rather
      // than silently redacting the whole payload.
      throw new Error('redaction patterns must be non-empty strings');
    }
    let current = 0;
    for (const ch of pattern) {
      let next = nodes[current].next[ch];
      if (next === undefined) {
        next = nodes.length;
        nodes.push(new Node());
        nodes[current].next[ch] = next;
      }
      current = next;
    }
    nodes[current].terminal = true;
  }

  // Breadth-first construction of failure links. Children of the root fail to
  // the root; deeper nodes inherit their parent's failure chain.
  const queue = [];
  for (const ch of Object.keys(nodes[0].next)) {
    const child = nodes[0].next[ch];
    nodes[child].fail = 0;
    queue.push(child);
  }

  while (queue.length > 0) {
    const current = queue.shift();
    for (const ch of Object.keys(nodes[current].next)) {
      const child = nodes[current].next[ch];
      let fallback = nodes[current].fail;
      while (fallback !== 0 && nodes[fallback].next[ch] === undefined) {
        fallback = nodes[fallback].fail;
      }
      const candidate = nodes[fallback].next[ch];
      nodes[child].fail = candidate !== undefined && candidate !== child ? candidate : 0;
      // Propagate terminality down failure links so a single check at scan
      // time is enough to know whether any pattern ends at this state.
      if (nodes[nodes[child].fail].terminal) {
        nodes[child].terminal = true;
      }
      queue.push(child);
    }
  }

  return { nodes, root: 0 };
}

/**
 * Redacts sensitive keys in structured log payloads.
 *
 * The automaton is built once in the constructor and reused for every scan.
 */
export class Redactor {
  /**
   * @param {string[]} patterns key names (or fragments) to treat as sensitive
   * @param {{caseSensitive?: boolean}} [options]
   */
  constructor(patterns, options = {}) {
    if (!Array.isArray(patterns)) {
      throw new TypeError('patterns must be an array of strings');
    }
    this.caseSensitive = Boolean(options.caseSensitive);
    const { nodes } = buildAutomaton(patterns, this.caseSensitive);
    this.nodes = nodes;
  }

  /**
   * Does this key name contain any sensitive pattern?
   *
   * @param {string} key
   * @returns {boolean}
   */
  matches(key) {
    const text = this.caseSensitive ? String(key) : String(key).toLowerCase();
    let state = 0;
    for (const ch of text) {
      while (state !== 0 && this.nodes[state].next[ch] === undefined) {
        state = this.nodes[state].fail;
      }
      const next = this.nodes[state].next[ch];
      state = next === undefined ? 0 : next;
      if (this.nodes[state].terminal) {
        return true;
      }
    }
    return false;
  }

  /**
   * Return a redacted copy of a structured payload.
   *
   * Arrays are walked element-wise and objects key-wise. Values of sensitive
   * keys are replaced by the REDACTED marker; everything else is copied
   * structurally. Non-plain values (functions, dates, etc.) are passed through
   * by reference, which is the honest thing to do: a Date is not a secret and
   * cloning it would change its identity.
   *
   * @param {unknown} payload
   * @returns {unknown}
   */
  redact(payload) {
    if (Array.isArray(payload)) {
      return payload.map((item) => this.redact(item));
    }
    if (payload !== null && typeof payload === 'object') {
      const out = {};
      for (const key of Object.keys(payload)) {
        if (this.matches(key)) {
          out[key] = REDACTED;
        } else {
          out[key] = this.redact(payload[key]);
        }
      }
      return out;
    }
    return payload;
  }
}
