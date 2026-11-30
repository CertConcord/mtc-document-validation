import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-mldsa65.json');
const vectors = load('raw-mtc-mldsa65-cases.json');
const bytes = id => Buffer.from(corpus.objects[id].base64, 'base64');
const sha = value => createHash('sha256').update(value).digest('hex');

test('ML-DSA-65 corpus records exact objects and the admitted public key', () => {
  assert.equal(corpus.format, 'original-mtc08-mldsa65-corpus-v1');
  assert.equal(vectors.format, 'original-mtc08-mldsa65-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(bytes(id).length, item.bytes, id);
    assert.equal(sha(bytes(id)), item.sha256, id);
  }
  const ca = Buffer.from(corpus.policies.mldsa65.cosigners[0].publicKeySpkiBase64, 'base64');
  assert.equal(ca.length, 1974);
  assert.equal(sha(ca), corpus.publicKeySha256['ca-mldsa65']);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const run = () => assessRawMtcIssuance({certificateDer: bytes(vector.certificate), policy: corpus.policies[vector.policy]});
  if (vector.expected === 'MTC_POLICY') {
    assert.throws(run, {code: 'MTC_POLICY'});
    return;
  }
  const result = run();
  if (vector.expected === 'ISSUANCE_PROVEN') {
    assert.equal(result.decision, 'ISSUANCE_PROVEN');
    assert.deepEqual(result.cosignatures, vector.cosignatures);
  } else {
    assert.equal(result.decision, 'REJECTED');
    assert.equal(result.reason, vector.expected);
  }
});
