import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {corpusObjects, run, sha} from './announced-revocations-run.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-hold-beside-group.json', import.meta.url)));
const objects = corpusObjects(corpus);

test('the corpus of holds beside revocation groups keeps its cases and public objects', () => {
  assert.equal(corpus.format, 'hold-beside-group-v1');
  assert.equal(corpus.cases.length, 572);
  assert.equal(new Set(corpus.cases.map(c => c.id)).size, corpus.cases.length);
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(objects.get(id).length, item.bytes, id);
    assert.equal(sha(objects.get(id)), id);
  }
});

test('the archive step refuses an evaluation time that is no number of seconds', () => {
  for (const evaluatedAt of [NaN, null, 'bad', [], 1.5, -Infinity])
    assert.throws(() => archiveTsaStatus({stamps: [], admitted: [], crls: [], evaluatedAt}), TypeError);
});

for (const row of corpus.cases) test(row.id, () => {
  const results = row.times.map(at => run(row.entry === 'history' ? {...row, queryAt: [], checkIntervals: true} : row, at, objects));
  assert.deepEqual(row.entry === 'history' ? results.map(({result, facts}) => ({result, ...(facts.length ? {facts: facts.map(f => f.slice(0, 3))} : {})}))
    : results.map(x => x.result), row.expected);
});
