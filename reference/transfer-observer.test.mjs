import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRetirementChain, assessRotatingRetirementChain} from './raw-retirement-closure.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = json('raw-transfer-observer.json');
const vectors = json('raw-transfer-observer-cases.json');
const chainCorpus = json(corpus.chainCorpus);
const base = json(json(chainCorpus.baseCorpus).baseCorpus);
const pub = json('raw-publication-witness.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = item => Buffer.from(item.base64, 'base64');
const b64 = v => Buffer.from(v, 'base64');
const envelope = item => ({raw: b64(item.rawBase64), signature: b64(item.signatureBase64)});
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

test('transfer observer corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-transfer-observer-corpus-v1');
  assert.equal(vectors.format, 'original-transfer-observer-cases-v1');
  for (const item of [...corpus.chain, ...Object.values(corpus.receipts).flatMap(Object.values)]) {
    assert.equal(sha(b64(item.rawBase64)), item.rawSha256);
    assert.equal(sha(b64(item.signatureBase64)), item.signatureSha256);
  }
  for (const handoff of Object.values(corpus.transfers).flat()) {
    assert.equal(sha(b64(handoff.rawBase64)), handoff.rawSha256);
    for (const o of handoff.observations) assert.equal(sha(b64(o.rawBase64)), o.rawSha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const p = publication(), original = originals(p);
  const policy = structuredClone(corpus.policy);
  policy.archiveSuccession = structuredClone(corpus.successions['A-B-C']);
  if (!vector.noObservers) {
    policy.transferObservers = structuredClone(corpus.observers);
    policy.requiredObservers = vector.required;
  }
  if (vector.alias) policy.transferObservers.push({observerId: 'observer:O1-alias',
    observerPublicKeySpkiBase64: policy.transferObservers[0].observerPublicKeySpkiBase64});
  if (vector.rotationKeyFromArchive) policy.inventoryRotationKeys = [policy.archiveSuccession[1].archivePublicKeySpkiBase64];
  if (vector.observerKeyFromArchive) policy.transferObservers[0].observerPublicKeySpkiBase64 = policy.archiveSuccession[1].archivePublicKeySpkiBase64;
  const wanted = new Set(policy.required.map(x => x.id));
  const retrieved = Object.entries(corpus.receipts.C).filter(([id]) => wanted.has(id) || !Object.hasOwn(chainCorpus.renewals, id))
    .map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  if (vector.format === 'rotation') {
    // mtc105 fold-in: a v3 chain may not rotate back to a retired inventory key.
    const rotationPolicy = {...structuredClone(corpus.policy), inventoryRotationAllowed: true,
      inventoryRotationKeys: [...corpus.inventoryRotationKeys, corpus.inventoryKeySpkiBase64]};
    let code;
    try { assessRotatingRetirementChain({policy: rotationPolicy, publication: p, retrieved: [], checkAt: corpus.checkAt,
      chain: corpus.rotatingBackChain.map(envelope)}); } catch (error) { code = error.code; }
    return assert.equal(code, vector.expected);
  }
  const transfers = corpus.transfers[vector.transfers].map(x => ({raw: b64(x.rawBase64),
    predecessorSignature: b64(x.predecessorSignatureBase64), successorSignature: b64(x.successorSignatureBase64),
    observations: x.observations.map(envelope)}));
  let outcome;
  try {
    const r = assessRetirementChain({policy, publication: p, retrieved, checkAt: corpus.checkAt, chain: corpus.chain.map(envelope), transfers});
    outcome = r.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? r.decision : (r.reasons?.[0]?.code ?? r.decision);
    if (outcome !== 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS') assert.equal(r.decision, 'INDETERMINATE');
  } catch (error) {
    if (!error.code) throw error;
    outcome = error.code;
  }
  assert.equal(outcome, vector.expected);
});
