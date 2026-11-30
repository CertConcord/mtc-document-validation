import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-relative-mldsa.json');
const vectors = load('raw-mtc-relative-mldsa-cases.json');
const decode = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('relative ML-DSA-44 corpus records exact bytes and admitted public keys', () => {
  assert.equal(corpus.format, 'original-mtc08-relative-mldsa44-corpus-v1');
  assert.equal(vectors.format, 'original-mtc08-relative-mldsa44-cases-v1');
  for (const item of [corpus.certificate, corpus.publication, ...Object.values(corpus.checkpoints)
    .flatMap(x => [x.message, x.signature])]) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(sha(decode(item)), item.sha256);
  }
  const ca = Buffer.from(corpus.policies.caMlMirrorEd.cosigners[0].publicKeySpkiBase64, 'base64');
  assert.equal(sha(ca), corpus.publicKeySha256['ca-mldsa44']);
});

// The rejected context and text-format signatures are genuine: node:crypto
// verify(null, message, key, signature) without a context rejects them over the
// checkpoint message, and they verify only with the context or over the text.
test('context and text-format checkpoint signatures verify only against their own inputs', () => {
  const key = createPublicKey({key: Buffer.from(corpus.policies.caMlMirrorEd.cosigners[0].publicKeySpkiBase64,
    'base64'), format: 'der', type: 'spki'});
  const message = decode(corpus.checkpoints.ca.message);
  const context = decode(corpus.checkpoints.caContext.signature);
  assert.equal(verify(null, message, key, context), false);
  assert.equal(verify(null, message, {key, context: Buffer.from('subtree/v1')}, context), true);
  const text = decode(corpus.checkpoints.caCheckpointText.signature);
  assert.equal(verify(null, message, key, text), false);
  assert.equal(verify(null, Buffer.from(corpus.inputs.checkpointText, 'utf8'), key, text), true);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawMtcRelativeIssuance({
    certificateDer: decode(corpus.certificate), policy: corpus.policies[vector.policy],
    landmarkPublication: decode(corpus.publication),
    checkpointSignatures: vector.checkpointKeys.map(name => {
      const item = corpus.checkpoints[name];
      return {idHex: item.idHex, message: decode(item.message), signature: decode(item.signature)};
    }),
    subtreeConsistencyProof: Buffer.alloc(0)});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.expected === 'RELATIVE_ISSUANCE_BOUND') {
    assert.equal(result.mtcRevision, '08');
    assert.equal(result.subtreeSha256, corpus.expectedLeafSha256);
    assert.deepEqual(result.admittedRoles, ['ca', 'mirror']);
    assert.deepEqual(result.cosignatures, vector.cosignatures);
  }
});
