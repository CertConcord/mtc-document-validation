import {assessLaterRecordFixture} from './record-exits-run.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import expectations from './record-exits-expectations.json' with {type: 'json'};
const accepted = expectations['raw-later-record-receipts-cases.json'];

const load = file => JSON.parse(readFileSync(new URL(`../${file}`, import.meta.url)));
const vectors = load('vectors/raw-later-record-receipts-cases.json');
const corpus = load(vectors.corpus), merged = load(vectors.mergedCorpus);
const b64 = item => Buffer.from(item.base64, 'base64');
const label = r => r.reason ? r.decision + '/' + r.reason : r.decision;

test('the later record receipt corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-later-record-receipts-corpus-v1');
  assert.equal(vectors.format, 'original-later-record-receipts-cases-v1');
  for (const item of [corpus.document, ...['certificates', 'baseRecords', 'records', 'evidence'].flatMap(k => Object.values(corpus[k])),
    ...Object.values(corpus.tsas).flatMap(Object.values), ...Object.values(corpus.documents).flatMap(Object.values)]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(createHash('sha256').update(b64(item)).digest('hex'), item.sha256);
  }
});

// unauthenticated: the number of later records that a positive result reports as unproven.
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessLaterRecordFixture(corpus, vectors, merged, vector);
  if (Object.hasOwn(accepted, vector.id)) {
    assert.deepEqual(result, {
      decision: 'UNSUPPORTED', reason: 'CRL_STATUS_REFERRAL_UNSUPPORTED',
      signedDataSha256: '1ca00baf55b9a55741f59a18f4920086d41b640ca5933c0d0223450bc80e5006'
    });
    assert.equal(Object.hasOwn(result, 'longTerm'), false);
    return;
  }
  assert.equal(label(result), vector.expected);
  assert.equal(Object.hasOwn(vector, 'unauthenticated'), !result.reason);
  if (vector.unauthenticated !== undefined)
    assert.equal(result.longTerm.unauthenticatedLaterRecords, vector.later.length ? vector.unauthenticated : undefined);
});
