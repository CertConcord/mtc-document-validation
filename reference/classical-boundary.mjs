// Test support for the PQ-first S2 classical deadline gate (cert-der.mjs). Each gated entry runs one positive
// vector with the deadline moved around the vector's own state time, so no other time check changes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {observeClassical} from './cert-der.mjs';

const ALGORITHMS = ['ed25519', 'ecdsa-p256', 'ecdsa-p384', 'rsa'];
const deadlines = at => Object.fromEntries(ALGORITHMS.map(a => [a, at]));
const cover = upper => ({signatureHash}) => ({coverUpperBound: upper, signatureHash});

// Runs fn and returns its result with the classical events it caused.
export function observed(fn) {
  const events = [];
  observeClassical(event => events.push(event));
  try { return {result: fn(), events}; }
  finally { observeClassical(null); }
}

// run(extra) evaluates the entry with extra input fields; stateTime is the vector's state time in seconds;
// roles are role prefixes the entry must pass through classicalAdmitted.
export function classicalBoundaries(name, {run, stateTime, prefix, positive, roles}) {
  const code = `${prefix}_CLASSICAL_DEADLINE_NO_POE`;
  const check = (extra, admitted) => {
    const {result, events} = observed(() => run(extra));
    assert.deepEqual(events.filter(e => e.event === 'note' && !e.gated), [], 'every classical signature is gated');
    const decided = events.filter(e => e.event === 'decide').map(e => e.role);
    for (const role of roles) assert.ok(decided.some(r => r.startsWith(role)), `classicalAdmitted saw ${role}`);
    if (admitted) assert.ok(positive(result), JSON.stringify(result.reason ?? result.decision));
    else {
      assert.equal(result.decision, 'INDETERMINATE');
      assert.equal(result.reason, code);
    }
  };
  test(`${name}: state time one second before the deadline counts`, () =>
    check({classicalDeadlines: deadlines(stateTime + 1)}, true));
  test(`${name}: state time equal to the deadline needs coverage`, () =>
    check({classicalDeadlines: deadlines(stateTime)}, false));
  test(`${name}: coverage bound equal to the deadline does not cover`, () =>
    check({classicalDeadlines: deadlines(stateTime), classicalCoverage: cover(stateTime)}, false));
  test(`${name}: coverage bound one second before the deadline covers`, () =>
    check({classicalDeadlines: deadlines(stateTime), classicalCoverage: cover(stateTime - 1)}, true));
}

// The two callback failure cases, run once.
export function classicalCallbackFailures(name, {run, stateTime, prefix}) {
  const code = `${prefix}_CLASSICAL_DEADLINE_NO_POE`;
  test(`${name}: a throwing coverage callback is no coverage`, () => {
    const result = run({classicalDeadlines: deadlines(stateTime),
      classicalCoverage: () => { throw new Error('coverage source unavailable'); }});
    assert.equal(result.reason, code);
  });
  test(`${name}: coverage for another signature hash is no coverage`, () => {
    const result = run({classicalDeadlines: deadlines(stateTime),
      classicalCoverage: () => ({coverUpperBound: stateTime - 1, signatureHash: '00'.repeat(32)})});
    assert.equal(result.reason, code);
  });
}

// One digest over every expectation in the top-level case lists of cases.json and vectors/*.json: the case ID
// with each field whose name starts with "expected", and "reason". A test compares it with the digest of the
// base branch after undoing the expectation changes it names, so no other expectation can change unnoticed.
export function expectationDigest(files, {changed = {}, added = []} = {}) {
  const rows = [];
  for (const [name, text] of files) {
    let parsed;
    try { parsed = JSON.parse(text); } catch { continue; }
    if (!Array.isArray(parsed?.cases)) continue;
    for (const item of parsed.cases) {
      if (!item || typeof item.id !== 'string' || added.includes(item.id)) continue;
      const undo = changed[item.id];
      const fields = Object.keys(item).filter(k => k.startsWith('expected') || k === 'reason').sort()
        .map(k => [k, undo && k === 'expected' && item[k] === undo.to ? undo.from : item[k]]);
      rows.push(JSON.stringify([name, item.id, fields]));
    }
  }
  return createHash('sha256').update(rows.sort().join('\n')).digest('hex');
}
