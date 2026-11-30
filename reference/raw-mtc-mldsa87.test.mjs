import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-mldsa87.json');
const vectors = load('raw-mtc-mldsa87-cases.json');
const decode = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('ML-DSA-87 corpus records exact bytes and admitted public keys', () => {
  assert.equal(corpus.format, 'original-mtc08-mldsa87-corpus-v1');
  assert.equal(vectors.format, 'original-mtc08-mldsa87-cases-v1');
  const relative = corpus.relative;
  for (const item of [...Object.values(corpus.objects), relative.certificate, relative.publication,
    ...Object.values(relative.checkpoints).flatMap(x => [x.message, x.signature])]) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(sha(decode(item)), item.sha256);
  }
  const ca = Buffer.from(corpus.policies.bothMl87.cosigners[0].publicKeySpkiBase64, 'base64');
  assert.equal(ca.length, 2614);
  assert.equal(sha(ca), corpus.publicKeySha256['ca-mldsa87']);
});

// The context signature is genuine: verify without a context rejects it and
// verify with the context accepts it. It is the CA entry, the first of two.
test('the ML-DSA-87 context signature verifies only with its context', () => {
  const key = createPublicKey({key: Buffer.from(corpus.policies.bothMl87.cosigners[0].publicKeySpkiBase64, 'base64'),
    format: 'der', type: 'spki'});
  const certificate = decode(corpus.objects['mldsa87-context']);
  const mirrorEntry = 1 + 4 + 2 + 4627;
  const signature = certificate.subarray(-(mirrorEntry + 4627), -mirrorEntry);
  assert.equal(signature.length, 4627);
  const subtree = Buffer.from(corpus.inputs.caCosignedSubtreeHex, 'hex');
  assert.equal(verify(null, subtree, key, signature), false);
  assert.equal(verify(null, subtree, {key, context: Buffer.from('subtree/v1')}, signature), true);
});

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.relative) {
    const relative = corpus.relative;
    const result = assessRawMtcRelativeIssuance({certificateDer: decode(relative.certificate), policy: relative.policy,
      landmarkPublication: decode(relative.publication),
      checkpointSignatures: vector.checkpointKeys.map(name => {
        const item = relative.checkpoints[name];
        return {idHex: item.idHex, message: decode(item.message), signature: decode(item.signature)};
      }), subtreeConsistencyProof: Buffer.alloc(0)});
    assert.equal(result.reason ?? result.decision, vector.expected);
    if (vector.cosignatures) assert.deepEqual(result.cosignatures, vector.cosignatures);
    return;
  }
  const run = () => assessRawMtcIssuance({certificateDer: decode(corpus.objects[vector.certificate]),
    policy: corpus.policies[vector.policy]});
  if (vector.expected === 'MTC_POLICY') {
    assert.throws(run, {code: 'MTC_POLICY'});
    return;
  }
  const result = run();
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.cosignatures) assert.deepEqual(result.cosignatures, vector.cosignatures);
});
