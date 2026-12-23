import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-mldsa.json');
const vectors = load('raw-mtc-mldsa-cases.json');
const bytes = id => Buffer.from(corpus.objects[id].base64, 'base64');
const sha = value => createHash('sha256').update(value).digest('hex');

test('ML-DSA-44 corpus records exact objects and admitted public keys', () => {
  assert.equal(corpus.format, 'original-mtc08-mldsa44-corpus-v1');
  assert.equal(vectors.format, 'original-mtc08-mldsa44-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(bytes(id).length, item.bytes, id);
    assert.equal(sha(bytes(id)), item.sha256, id);
  }
  const ca = Buffer.from(corpus.policies.caOnly.cosigners[0].publicKeySpkiBase64, 'base64');
  assert.equal(ca.length, 1334);
  assert.equal(sha(ca), corpus.publicKeySha256['ca-mldsa44']);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const run = () => assessRawMtcIssuance({certificateDer: bytes(vector.certificate),
    policy: corpus.policies[vector.policy]});
  if (vector.expected === 'MTC_POLICY') {
    assert.throws(run, {code: 'MTC_POLICY'});
    return;
  }
  const result = run();
  if (vector.expected === 'ISSUANCE_PROVEN') {
    assert.equal(result.decision, 'ISSUANCE_PROVEN');
    assert.equal(result.mtcRevision, '08');
    assert.deepEqual(result.cosignatures, vector.cosignatures);
  } else {
    assert.equal(result.decision, 'REJECTED');
    assert.equal(result.reason, vector.expected);
  }
});

// The rejected signatures are genuine ML-DSA-44 signatures over other inputs:
// node:crypto verify(null, message, key, signature), with no context argument,
// rejects them; they verify only with the context or over the checkpoint text.
// Each proof holds one signature, so it is the last 2420 certificate bytes.
test('context and checkpoint-text signatures verify only against their own inputs', () => {
  const key = createPublicKey({key: Buffer.from(corpus.policies.caOnly.cosigners[0].publicKeySpkiBase64, 'base64'),
    format: 'der', type: 'spki'});
  const subtree = Buffer.from(corpus.inputs.caOneCosignedSubtreeHex, 'hex');
  const text = Buffer.from(corpus.inputs.caOneCheckpointText, 'utf8');
  const context = bytes('mldsa-context-signature').subarray(-2420);
  assert.equal(verify(null, subtree, key, context), false);
  assert.equal(verify(null, subtree, {key, context: Buffer.from('subtree/v1')}, context), true);
  const checkpoint = bytes('mldsa-checkpoint-text').subarray(-2420);
  assert.equal(verify(null, subtree, key, checkpoint), false);
  assert.equal(verify(null, text, key, checkpoint), true);
  const genuine = bytes('mldsa-ca-one').subarray(-2420);
  assert.equal(verify(null, subtree, key, genuine), true);
});
