// draft-60: the custody-mldsa checks with ML-DSA-65 archive-C and publication log keys.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveCustodyHistory} from './custody-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-custody-mldsa65.json');
const vectors = load('raw-custody-mldsa65-cases.json');
const evolution = load('raw-transfer-set-evolution.json');
const {retirement} = load('coherent-document-evidence.json');
const b64 = value => Buffer.from(value, 'base64');
const decode = item => b64(item.base64);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const signedRecord = item => Buffer.concat([b64(item.rawBase64), b64(item.signatureBase64)]);
const oldSetRaw = decode(evolution.oldSet), newSetRaw = decode(evolution.newSet);
const oldSet = JSON.parse(oldSetRaw.toString('utf8')), newSet = JSON.parse(newSetRaw.toString('utf8'));
const newItem = newSet.items.find(item => item.id === 'retirement-manifest');
const originals = {...Object.fromEntries(Object.entries(retirement.originals)
  .map(([id, item]) => [id, decode(item)])),
  'publication-head': signedRecord(retirement.publication.head),
  'monitor-observation': signedRecord(retirement.publication.monitor),
  'consistency-proof': decode(retirement.publication.proof),
  'retirement-manifest': decode(evolution.manifestOriginal)};
for (const [index, item] of retirement.publication.entries.entries())
  originals[`log-entry:${index}`] = decode(item);

function recordBytes(id) {
  const o = corpus.signedRecords[id];
  return Buffer.concat([...(o.predecessorSignature
    ? [decode(o.raw), decode(o.predecessorSignature), decode(o.successorSignature)]
    : [decode(o.raw), decode(o.signature)]), ...(o.trailing ? [decode(o.trailing)] : [])]);
}

function head(name) {
  const item = corpus.heads[name];
  return {entries: item.entryIds.map(recordBytes), anchor: item.anchor,
    proof: Buffer.from(item.proofHex, 'hex'),
    head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
    monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
}

function input(vector) {
  const d = vectors.defaults;
  const resolution = vector.head ?? d.head;
  const premises = {...d.premises, ...(vector.headObservedAt ? {headObservedAt: vector.headObservedAt} : {})};
  const supplied = [];
  for (const id of corpus.heads[resolution].entryIds) {
    const row = JSON.parse(decode(corpus.signedRecords[id].raw).toString('utf8'));
    if (!row.observerId) continue;
    for (const item of row.items) supplied.push({handoffId: row.handoffId, itemId: item.id, bytes: originals[item.id]});
  }
  return {profileId: d.profileId, evaluatedAt: d.evaluatedAt,
    transferPolicy: {initialCustodianId: 'mtc-issuer', observerId: 'observer',
      selectedAt: oldSet.selectedAt, retiredAt: retirement.policy.retiredAt,
      documentThrough: retirement.policy.documentThrough, requiredSetSha256: evolution.oldSet.sha256,
      custodianKeys: ['mtc-issuer', 'archive-A', 'archive-B', 'archive-C'].map(id =>
        ({id, publicKeySpkiBase64: corpus.policyKeys[id]})),
      observerPublicKeySpkiBase64: corpus.policyKeys.observer,
      ...(vector.successorPolicy === false ? {} : {successorSet: {selectedAt: newSet.selectedAt, requiredSetSha256: evolution.newSet.sha256,
        admittedNewItems: [{id: newItem.id, sha256: newItem.sha256,
          admittedAt: vector.admittedAt ?? evolution.claimedTimes.manifestDeclaration}]}})},
    requiredSetRaw: oldSetRaw, supplied,
    ...(vector.successorSetRaw === 'omitted' ? {} :
      {successorSetRaw: vector.successorSetRaw === 'required' ? oldSetRaw : newSetRaw}),
    publicationPolicy: corpus.publicationPolicy, premises,
    resolutionHead: head(resolution), laterHeads: (vector.laterHeads ?? []).map(name => head(name))};
}

test('mixed-algorithm custody corpus re-signs the frozen section 5.4 raws and records its public keys', () => {
  assert.equal(corpus.format, 'original-custody-mldsa65-corpus-v1');
  assert.equal(vectors.format, 'original-custody-mldsa65-cases-v1');
  for (const [id, type] of Object.entries(corpus.keyTypes))
    assert.equal(createPublicKey({key: b64(corpus.publicKeySpki[id]), format: 'der', type: 'spki'}).asymmetricKeyType, type, id);
  for (const id of ['first', 'firstObserved', 'second', 'secondObserved'])
    assert.ok(decode(corpus.signedRecords[id].raw).equals(decode(evolution.signedRecords[id].raw)), id);
  for (const [id, item] of Object.entries(corpus.signedRecords))
    for (const part of Object.values(item)) assert.equal(sha(decode(part)), part.sha256, id);
  for (const [id, spki] of Object.entries(corpus.policyKeys))
    assert.equal(sha(b64(spki)), corpus.publicKeySha256[id], id);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const run = () => resolveCustodyHistory(input(vector));
  if (!['HISTORY_FACTS_RESOLVED', 'BOUNDED'].includes(vector.expected)) {
    assert.throws(run, {code: vector.expected});
    return;
  }
  const result = run();
  assert.equal(result.decision, vector.expected);
  assert.equal(result.reason, vector.reason ?? null);
  assert.equal(result.custody.knowledgeThrough, vector.knowledgeThrough);
  assert.equal(result.custody.lastCustodianId, vector.lastCustodianId ?? 'archive-B');
});
