import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-timestamp-mldsa65.json');
const vectors = load('raw-timestamp-mldsa65-cases.json');
const ml = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('ML-DSA-65 timestamp corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-timestamp-mldsa65-corpus-v1');
  assert.equal(vectors.format, 'original-timestamp-mldsa65-cases-v1');
  for (const item of [corpus.tsa, ...Object.values(corpus.tokens)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  assert.equal(corpus.policy.issuerSha256, sha(b64(ml.issuer.base64)));
});

for (const vector of vectors.cases) test(vector.id, () => {
  const r = assessRawTimestampToken({tokenDer: b64(corpus.tokens[vector.token].base64), coveredDer: b64(ml.covered.base64),
    tsaDer: b64(corpus.tsa.base64), issuerDer: b64(ml.issuer.base64), policy: structuredClone(corpus.policy)});
  assert.equal(r.decision === 'SIGNED_CLAIM' ? r.decision : r.reasons[0], vector.expected);
});
