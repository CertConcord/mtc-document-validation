import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {corpusObjects, rawStatus, readDocument, run, sha, unpack} from './announced-revocations-run.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-announced-revocations.json', import.meta.url)));
const objects = corpusObjects(corpus);

test('announced revocation corpus retains exact public objects', () => {
  assert.equal(corpus.format, 'announced-revocations-v1');
  assert.equal(corpus.cases.length, 608);
  assert.equal(new Set(corpus.cases.map(c => c.id)).size, corpus.cases.length);
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(objects.get(id).length, item.bytes, id);
    assert.equal(sha(objects.get(id)), id);
  }
});

for (const row of corpus.cases) test(row.id, () => {
  const results = row.times.map(at => run(row, at, objects));
  if (row.entry === 'history' || row.entry === 'document') {
    if (row.entry === 'history') assert.deepEqual(row.times, [corpus.nextUpdate, corpus.nextUpdate + 1]);
    assert.deepEqual(results[0], results[1], 'both evaluations agree');
  }
  const expected = Array.isArray(row.expected) ? row.expected : row.times.map(() => row.expected);
  // Every later record of these rows has a proven signer, so later counts the compared ones and no other.
  assert.deepEqual(results, expected.map(x => x.later === undefined ? x : {...x, unauthenticated: 0}));
});

test('announced and listed revocations expose the same protected status fields', () => {
  const fields = id => {
    const row = corpus.cases.find(c => c.id === id);
    const {longTerm} = readDocument(row, unpack(row.input, objects), corpus.nextUpdate);
    const [record] = longTerm.statusRecords;
    assert.equal(record.status, 'REVOKED');
    return Object.keys(record).sort();
  };
  assert.deepEqual(fields('document/cades/protected/after-upper'), fields('document/cades/protected/pair/listed'));
});

for (const kind of ['ordinary', 'standalone', 'relative']) test(`single/${kind}/input-fields`, () => {
  const row = corpus.cases.find(c => c.id === `single/${kind}/group`);
  const input = unpack(row.input, objects);
  const at = corpus.nextUpdate + 1;
  const expected = row.expected.at(-1);
  assert.equal(expected.result, 'INDETERMINATE STATUS_INTERVAL_NOT_COVERED');
  assert.deepEqual(rawStatus(row.entry, {...input, announcedWithinInterval: false,
    history: {announcedWithinInterval: false}, policy: {...input.policy, announcedWithinInterval: false}}, at), expected);
});
