import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRetirementChain, assessRotatingRetirementChain} from './raw-retirement-closure.mjs';

const json = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = json('raw-archive-transfer.json');
const vectors = json('raw-archive-transfer-cases.json');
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

test('archive transfer corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-archive-transfer-corpus-v1');
  assert.equal(vectors.format, 'original-archive-transfer-cases-v1');
  for (const item of [...corpus.chain, ...corpus.rotatingChain, ...Object.values(corpus.receipts).flatMap(Object.values)]) {
    assert.equal(sha(b64(item.rawBase64)), item.rawSha256);
    assert.equal(sha(b64(item.signatureBase64)), item.signatureSha256);
  }
  for (const item of Object.values(corpus.transfers).flat()) assert.equal(sha(b64(item.rawBase64)), item.rawSha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const p = publication(), original = originals(p);
  const policy = structuredClone(corpus.policy);
  if (vector.succession) policy.archiveSuccession = structuredClone(corpus.successions[vector.succession]);
  if (vector.rotating) {
    policy.inventoryRotationAllowed = true;
    policy.inventoryRotationKeys = structuredClone(corpus.inventoryRotationKeys);
  }
  if (vector.repeatKey) policy.archiveSuccession[1].archivePublicKeySpkiBase64 = policy.archiveSuccession[0].archivePublicKeySpkiBase64;
  const wanted = new Set(policy.required.map(x => x.id));
  const retrieved = Object.entries(corpus.receipts[vector.receipts])
    .filter(([id]) => wanted.has(id) || !Object.hasOwn(chainCorpus.renewals, id))
    .map(([id, item]) => ({id, bytes: Buffer.from(original[id]), receipt: envelope(item)}));
  const transfers = vector.transfers ? corpus.transfers[vector.transfers].map(x => ({raw: b64(x.rawBase64),
    predecessorSignature: b64(x.predecessorSignatureBase64), successorSignature: b64(x.successorSignatureBase64)})) : undefined;
  let outcome, result;
  try {
    const assess = vector.rotating ? assessRotatingRetirementChain : assessRetirementChain;
    result = assess({policy, publication: p, retrieved, checkAt: corpus.checkAt,
      chain: (vector.rotating ? corpus.rotatingChain : corpus.chain).map(envelope), ...(transfers ? {transfers} : {})});
    outcome = result.decision === 'BOUND_RETIREMENT_RETRIEVAL_CLAIMS' ? result.decision : (result.reasons?.[0]?.code ?? result.decision);
  } catch (error) {
    if (!error.code) throw error;
    outcome = error.code;
  }
  assert.equal(outcome, vector.expected);
  if (vector.archiveId) {
    assert.equal(result.archiveId, vector.archiveId);
    assert.equal(result.transferCount, vector.transferCount);
  }
});
