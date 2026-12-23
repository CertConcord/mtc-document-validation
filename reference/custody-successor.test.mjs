import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveCustodyHistory} from './custody-resolution.mjs';
import {assessHistory} from './history.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-custody-successor-resolution.json');
const vectors = load('raw-custody-successor-resolution-cases.json');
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
  const o = evolution.signedRecords[id];
  return o.predecessorSignature
    ? Buffer.concat([decode(o.raw), decode(o.predecessorSignature), decode(o.successorSignature)])
    : Buffer.concat([decode(o.raw), decode(o.signature)]);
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
  const headName = vector.head ?? d.head;
  const supplied = [];
  for (const id of corpus.heads[headName].entryIds) {
    const row = JSON.parse(decode(evolution.signedRecords[id].raw).toString('utf8'));
    if (!row.observerId) continue;
    for (const item of row.items) supplied.push({handoffId: row.handoffId, itemId: item.id,
      bytes: originals[item.id]});
  }
  return {profileId: d.profileId, evaluatedAt: d.evaluatedAt,
    transferPolicy: {initialCustodianId: 'mtc-issuer', observerId: 'observer',
      selectedAt: oldSet.selectedAt, retiredAt: retirement.policy.retiredAt,
      documentThrough: retirement.policy.documentThrough, requiredSetSha256: evolution.oldSet.sha256,
      custodianKeys: ['mtc-issuer', 'archive-A', 'archive-B'].map(id =>
        ({id, publicKeySpkiBase64: evolution.policyKeys[id]})),
      observerPublicKeySpkiBase64: evolution.policyKeys.observer,
      successorSet: {selectedAt: newSet.selectedAt, requiredSetSha256: evolution.newSet.sha256,
        admittedNewItems: [{id: newItem.id, sha256: newItem.sha256,
          admittedAt: evolution.claimedTimes.manifestDeclaration}]}},
    requiredSetRaw: oldSetRaw,
    successorSetRaw: vector.successorSetRaw === 'oldSet' ? oldSetRaw : newSetRaw, supplied,
    publicationPolicy: corpus.publicationPolicy,
    premises: {...d.premises, ...vector.premises},
    resolutionHead: head(headName),
    laterHeads: (vector.laterHeads ?? []).map(name => head(name))};
}

test('original successor-set custody corpus is pinned to the frozen section 5.4 records', () => {
  assert.equal(corpus.format, 'original-custody-successor-resolution-corpus-v1');
  assert.equal(vectors.format, 'original-custody-successor-resolution-cases-v1');
  for (const [id, item] of Object.entries(corpus.records)) {
    const bytes = recordBytes(id);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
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
  if (vector.expected === 'BOUNDED') return;
  assert.equal(result.custody.subjectId, `set:${evolution.oldSet.sha256}`);
  assert.equal(result.custody.knowledgeThrough, vector.knowledgeThrough);
  assert.equal(result.facts.length, vector.facts);
  const c = result.custody;
  const policy = {profileId: c.profileId, requirements: [{role: c.role, subjectId: c.subjectId,
    scope: c.scope, sourceId: c.sourceId}]};
  for (const q of vector.history)
    assert.equal(assessHistory({stateAt: q.stateAt, knownAt: q.knownAt, policy,
      facts: result.facts}).decision, q.expected, JSON.stringify(q));
});
