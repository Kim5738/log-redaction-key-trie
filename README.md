# log-redaction-key-trie

Scans structured log payloads and replaces values whose keys contain any of a
configured set of sensitive names, using an Aho-Corasick automaton so the scan
costs one pass per key regardless of how many patterns are configured.

```js
import { Redactor, REDACTED } from './src/index.js';

const redactor = new Redactor(['password', 'token', 'authorization']);

redactor.redact({
  user: 'alice',
  password: 'hunter2',
  headers: { Authorization: 'Bearer abc' },
});
// {
//   user: 'alice',
//   password: '[REDACTED]',
//   headers: { Authorization: '[REDACTED]' },
// }
```

## Why this exists

The naive way to redact logs is to loop over every sensitive key and check it
against every key in the payload. That is fine for five patterns and a handful
of fields, and painful once the redaction list grows to hundreds of names and
the payload is a deeply nested event. Aho-Corasick collapses the pattern set
into a single automaton, so each key is scanned once.

The trade-off: the automaton is built once per `Redactor` instance and holds a
node per character of the pattern set. That is a fixed memory cost paid up
front, in exchange for scan time that no longer scales with the pattern count.

## Interpretation

Matching is **substring** matching, not whole-key equality. A key named
`user_password_hash` is redacted by the pattern `password`. This mirrors how
log keys are actually spelled in the wild. If you need exact-name matching,
pass the full key as the pattern.

Matching is **case-insensitive** by default, because `Authorization`,
`authorization`, and `AUTHORIZATION` are the same secret. Pass
`{ caseSensitive: true }` to opt out.

## API

### `new Redactor(patterns, options?)`

- `patterns`: `string[]` of sensitive key names or fragments. Empty strings
  throw, since an empty pattern would match every key.
- `options.caseSensitive`: `boolean`, default `false`.

### `redactor.matches(key)`

Returns `true` if the key contains any configured pattern.

### `redactor.redact(payload)`

Returns a structurally copied payload with values of sensitive keys replaced by
`REDACTED`. Arrays and plain objects are walked; primitives, `null`, and
non-plain objects (such as `Date`) are returned as-is. The input is never
mutated.

### `REDACTED`

The replacement marker, the string `'[REDACTED]'`.

## The awkward edge

A pattern that is a substring of a benign key will redact that key too. With
`password` configured, a key named `password_policy_url` is redacted even
though its value is not a secret. There is no way to distinguish the two from
the key name alone, so the library errs toward over-redaction: leaking a secret
is worse than blanking a policy URL.

## Design notes

The window stores values eagerly rather than keeping running aggregates. Running
sums drift with floating point over long streams, and recomputing from a small
buffer is cheap enough that the drift is not worth the speed.

## Performance

The window keeps a bounded buffer, so `push` is constant time and memory does not
grow with the length of the stream. `peak` and `trough` are linear in the window
size, which is the trade that keeps `push` cheap.

