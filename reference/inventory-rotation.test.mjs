import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRotatingRetirementChain} from './raw-retirement-closure.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = json('raw-inventory-rotation.json');
const vectors = json('raw-inventory-rotation-cases.json');
const chainCorpus = json(corpus.chainCorpus);
const base = json(json(chainCorpus.baseCorpus).baseCorpus);
const pub = json('raw-publication-witness.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = item => Buffer.from(item.base64, 'base64');
const envelope = item => ({raw: Buffer.from(item.rawBase64, 'base64'), signature: Buffer.from(item.signatureBase64, 'base64')});
const publication = () => ({entries: pub.entries.slice(0, 5).map(decode), head: envelope(pub.heads.five),
  monitor: envelope(pub.observations.five), anchor: structuredClone(pub.anchor), proof: Buffer.from(pub.proofs.five, 'hex')});
function originals(p) {
  const objects = Object.fromEntries(Object.entries(base.objects).map(([id, item]) => [id, decode(item)]));
  objects['publication-head'] = Buffer.concat([p.head.raw, p.head.signature]);
  objects['monitor-observation'] = Buffer.concat([p.monitor.raw, p.monitor.signature]);
  objects['consistency-proof'] = p.proof;
  for (const [index, entry] of p.entries.entries()) objects[`log-entry:${index}`] = entry;
  for (const [id, item] of Object.entries(chainCorpus.renewals)) objects[id] = decode(item);
  return objects;
}

test('inventory rotation corpus records exact bytes and keys', () => {
  assert.equal(corpus.format, 'original-inventory-rotation-corpus-v1');
  assert.equal(vectors.format, 'original-inventory-rotation-cases-v1');
  for (const item of [...Object.values(corpus.receipts), ...Object.values(corpus.chains).flat()]) {
    assert.equal(sha(Buffer.from(item.rawBase64, 'base64')), item.rawSha256);
    assert.equal(sha(Buffer.from(item.signatureBase64, 'base64')), item.signatureSha256);
  }
  assert.deepEqual(corpus.policy.inventoryRotationKeys.map(k => sha(Buffer.from(k, 'base64'))),
    [corpus.publicKeySha256.mldsa65, corpus.publicKeySha256.mldsa87, corpus.publicKeySha256.ed25519]);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const p = publication(), original = originals(p);
  const policy = structuredClone(corpus.policy);
  for (const id of vector.extraRequired ?? []) policy.required.push({id, role: 'preservation-evidence'});
  if (vector.rotationAllowed === false) delete policy.inventoryRotationAllowed;
  if (vector.pin) policy.inventoryRotationKeySha256s = vector.pin.map(k => corpus.publicKeySha256[k]);
  if (vector.algorithms) policy.inventoryAllowedAlgorithms = vector.algorithms;
  if (vector.archiveAsRotationKey) policy.inventoryRotationKeys.push(policy.archivePublicKeySpkiBase64);
  const wanted = new Set([...policy.required.map(x => x.id)]);
  const retrieved = Object.entries(corpus.receipts).filter(([id]) => wanted.has(id) || !Object.hasOwn(chainCorpus.renewals, id))
    .map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  let outcome;
  try {
    const r = assessRotatingRetirementChain({policy, publication: p, retrieved, checkAt: corpus.checkAt,
      chain: corpus.chains[vector.chain].map(envelope)});
    outcome = r.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? r.decision : (r.reasons?.[0]?.code ?? r.decision);
    if (outcome === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS') {
      assert.equal(r.chainLength, corpus.chains[vector.chain].length);
      assert.equal(r.pendingInventoryKeySpkiSha256, vector.pending ? corpus.publicKeySha256[vector.pending] : null);
    }
  } catch (error) {
    if (!error.code) throw error;
    outcome = error.code;
  }
  assert.equal(outcome, vector.expected);
});
