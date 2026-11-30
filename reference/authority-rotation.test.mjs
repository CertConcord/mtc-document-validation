import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawAuthorityHistory} from './raw-authority-history.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-authority-rotation.json');
const vectors = load('raw-authority-rotation-cases.json');
const base = load(corpus.baseCorpus);
const b64 = v => Buffer.from(v, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('authority rotation corpus records exact bytes and keys', () => {
  assert.equal(corpus.format, 'original-authority-rotation-corpus-v1');
  assert.equal(vectors.format, 'original-authority-rotation-cases-v1');
  for (const item of Object.values(corpus.streams).flat()) {
    assert.equal(sha(b64(item.rawBase64)), item.rawSha256);
    assert.equal(sha(b64(item.signatureBase64)), item.signatureSha256);
  }
  assert.equal(sha(b64(corpus.policy.requirements[0].publicKeySpkiBase64)), corpus.publicKeySha256.ed25519);
  assert.deepEqual(corpus.policy.rotationKeys.map(k => sha(b64(k))),
    [corpus.publicKeySha256.mldsa65, corpus.publicKeySha256.mldsa87, corpus.publicKeySha256.ed25519]);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const policy = structuredClone(corpus.policy);
  if (vector.rotationAllowed === false) delete policy.requirements[0].rotationAllowed;
  if (vector.withoutRotationKeys) delete policy.rotationKeys;
  if (vector.pin) policy.requirements[0].rotationKeySha256s = vector.pin.map(k => corpus.publicKeySha256[k]);
  if (vector.allowedAlgorithms) policy.requirements[0].allowedAlgorithms = vector.allowedAlgorithms;
  const records = [...corpus.streams[vector.stream].map(x => ({rawBase64: x.rawBase64, signatureBase64: x.signatureBase64})),
    ...corpus.actionRecords.map(id => ({rawBase64: base.objects[id].rawBase64, signatureBase64: base.objects[id].signatureBase64}))];
  const run = () => assessRawAuthorityHistory({stateAt: corpus.stateAt, knownAt: corpus.knownAt, policy, records,
    document: b64(base.document.base64)});
  if (vector.expected === 'BOUND_CLAIMS') {
    const result = run();
    assert.equal(result.decision, 'BOUND_CLAIMS');
    assert.equal(result.claims.length, 2);
  } else assert.throws(run, {code: vector.expected});
});
