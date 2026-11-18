import test from 'node:test';
import assert from 'node:assert/strict';
import { Redactor, REDACTED } from '../src/index.js';

test('exports the redaction marker', () => {
  assert.equal(REDACTED, '[REDACTED]');
});

test('matches a sensitive key exactly', () => {
  const r = new Redactor(['password']);
  assert.equal(r.matches('password'), true);
  assert.equal(r.matches('username'), false);
});

test('matches a sensitive key as a substring', () => {
  const r = new Redactor(['password']);
  assert.equal(r.matches('user_password_hash'), true);
});

test('is case-insensitive by default', () => {
  const r = new Redactor(['password']);
  assert.equal(r.matches('PASSWORD'), true);
  assert.equal(r.matches('PassWord'), true);
});

test('can be made case-sensitive', () => {
  const r = new Redactor(['password'], { caseSensitive: true });
  assert.equal(r.matches('password'), true);
  assert.equal(r.matches('Password'), false);
});

test('rejects empty patterns', () => {
  assert.throws(() => new Redactor(['']), /non-empty/);
});

test('rejects non-array patterns', () => {
  assert.throws(() => new Redactor('password'), TypeError);
});

test('redacts matching keys in a flat object', () => {
  const r = new Redactor(['password', 'token']);
  const input = { user: 'alice', password: 'hunter2', token: 'abc' };
  assert.deepEqual(r.redact(input), {
    user: 'alice',
    password: REDACTED,
    token: REDACTED,
  });
});

test('redacts keys nested in objects and arrays', () => {
  const r = new Redactor(['secret']);
  const input = {
    items: [{ secret: 'a', keep: 1 }, { nested: { secret: 'b' } }],
  };
  assert.deepEqual(r.redact(input), {
    items: [{ secret: REDACTED, keep: 1 }, { nested: { secret: REDACTED } }],
  });
});

test('does not mutate the original payload', () => {
  const r = new Redactor(['password']);
  const input = { password: 'hunter2', user: 'alice' };
  r.redact(input);
  assert.equal(input.password, 'hunter2');
});

test('passes primitives and null through untouched', () => {
  const r = new Redactor(['password']);
  assert.equal(r.redact('hello'), 'hello');
  assert.equal(r.redact(42), 42);
  assert.equal(r.redact(null), null);
  assert.equal(r.redact(true), true);
});

test('handles overlapping patterns via the failure links', () => {
  const r = new Redactor(['pass', 'password']);
  assert.equal(r.matches('password'), true);
  assert.equal(r.matches('pass'), true);
  assert.equal(r.matches('compass'), true);
  assert.equal(r.matches('nope'), false);
});

test('handles a key that only matches after a fallback', () => {
  // 'ab' then 'abc': scanning 'xabc' must fall back from the 'ab' branch.
  const r = new Redactor(['abc']);
  assert.equal(r.matches('xabc'), true);
  assert.equal(r.matches('xab'), false);
});
