import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';
import {assessRawMtcActiveSubtreeSet} from './raw-mtc-active-subtrees.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-later-checkpoint-mldsa.json');
const vectors = load('raw-mtc-later-checkpoint-mldsa-cases.json');
const decode = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('ML-DSA later-checkpoint corpus records exact bytes and admitted keys', () => {
  assert.equal(corpus.format, 'original-mtc08-later-checkpoint-mldsa-corpus-v1');
  assert.equal(vectors.format, 'original-mtc08-later-checkpoint-mldsa-cases-v1');
  for (const item of [corpus.certificate, corpus.publication, corpus.activeSet.publication, ...corpus.logEntries,
    ...Object.values(corpus.checkpoints).flatMap(x => [x.message, x.signature])]) {
    assert.equal(decode(item).length, item.bytes);
    assert.equal(sha(decode(item)), item.sha256);
  }
  const keys = corpus.policy.cosigners.map(x => Buffer.from(x.publicKeySpkiBase64, 'base64'));
  assert.equal(sha(keys[0]), corpus.publicKeySha256['ca-mldsa87']);
  assert.equal(sha(keys[1]), corpus.publicKeySha256['mirror-mldsa44']);
  // The other-key checkpoint is a genuine signature under a key outside the policy.
  const item = corpus.checkpoints.mirrorLater7OtherKey;
  const admitted = createPublicKey({key: keys[1], format: 'der', type: 'spki'});
  assert.equal(decode(item.signature).length, 2420);
  assert.equal(verify(null, decode(item.message), admitted, decode(item.signature)), false);
});

const signaturesOf = vector => vector.signatures.map(spec => {
  const frozen = corpus.checkpoints[spec.key];
  const proof = spec.proof === 'sixToSeven' ? corpus.activeSet.sixToSevenHex : corpus.logConsistency[spec.proof];
  return {idHex: frozen.idHex, message: decode(frozen.message), signature: decode(frozen.signature),
    ...(spec.proof ? {consistencyProof: Buffer.from(proof, 'hex')} : {})};
});

function active(vector) {
  const set = corpus.activeSet;
  const result = assessRawMtcActiveSubtreeSet({policy: corpus.policy,
    sourceAdmission: {sourceId: 'original-mtc08-publication', caIdHex: corpus.policy.caIdHex, logNumber: 1,
      logOrigin: '1.2.0.1', publicationSha256: set.publication.sha256, admittedAt: '1780000000',
      evaluatedAt: '1780000000', freshThrough: '1780000100', previousLatest: null, previousPublicationSha256: null,
      minimumTrustedTreeSize: '5', maxActiveLandmarksForLog: 3},
    landmarkPublication: decode(set.publication), acceptedHeadNumber: 3,
    referenceCheckpoint: {treeSize: set.referenceTreeSize, rootHash: Buffer.from(set.referenceRootHex, 'hex')},
    checkpointSignatures: signaturesOf(vector),
    subtreeProofs: set.subtrees.map(row => ({landmarkNumber: row.landmarkNumber, position: row.position,
      start: row.start, end: row.end, subtreeHash: Buffer.from(row.subtreeHashHex, 'hex'),
      proof: Buffer.from(row.proofHex, 'hex')}))});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.cosignatures) {
    assert.equal(result.subtrees.length, set.subtrees.length);
    assert.deepEqual(result.cosignatures, vector.cosignatures);
  }
}

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.active) return active(vector);
  const result = assessRawMtcRelativeIssuance({
    certificateDer: decode(corpus.certificate), policy: corpus.policy,
    landmarkPublication: decode(corpus.publication),
    referenceCheckpoint: {treeSize: corpus.reference.treeSize, rootHash: Buffer.from(corpus.reference.rootSha256, 'hex')},
    checkpointSignatures: signaturesOf(vector),
    subtreeConsistencyProof: Buffer.from(corpus.selectedSubtree.proofHex, 'hex')});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.cosignatures) {
    assert.equal(result.referenceTreeSize, 5);
    assert.deepEqual(result.cosignatures, vector.cosignatures);
  }
});
