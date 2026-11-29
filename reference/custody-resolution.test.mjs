import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveCustodyHistory} from './custody-resolution.mjs';
import {assessHistory} from './history.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-custody-resolution.json');
const vectors = load('raw-custody-resolution-cases.json');
const transfer = load('raw-transfer-claims.json');
const {retirement} = load('coherent-document-evidence.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const signedRecord = item => Buffer.concat([b64(item.rawBase64), b64(item.signatureBase64)]);
const originals = {...Object.fromEntries(Object.entries(retirement.originals)
  .map(([id, item]) => [id, b64(item.base64)])),
  'publication-head': signedRecord(retirement.publication.head),
  'monitor-observation': signedRecord(retirement.publication.monitor),
  'consistency-proof': b64(retirement.publication.proof.base64)};
for (const [index, item] of retirement.publication.entries.entries())
  originals[`log-entry:${index}`] = b64(item.base64);

function recordBytes(id) {
  const o = transfer.originals[id];
  return o.predecessorSignatureBase64
    ? Buffer.concat([b64(o.rawBase64), b64(o.predecessorSignatureBase64), b64(o.successorSignatureBase64)])
    : Buffer.concat([b64(o.rawBase64), b64(o.signatureBase64)]);
}

function head(name, mutateEntry) {
  const item = corpus.heads[name];
  const entries = item.entryIds.map(recordBytes);
  if (mutateEntry !== undefined) entries[mutateEntry][20] ^= 1;
  return {entries, anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
    head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
    monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
}

function input(vector) {
  const d = vectors.defaults;
  const headName = vector.head ?? d.head;
  const supplied = [];
  for (const id of corpus.heads[headName].entryIds) {
    const row = JSON.parse(b64(transfer.originals[id].rawBase64).toString('utf8'));
    if (!row.observerId) continue;
    for (const item of row.items) supplied.push({handoffId: row.handoffId, itemId: item.id,
      bytes: item.id === vector.substitute ? b64(transfer.controls.substitutedAuthorityOriginal.base64)
        : originals[item.id]});
  }
  return {profileId: d.profileId, evaluatedAt: d.evaluatedAt,
    transferPolicy: {initialCustodianId: 'mtc-issuer', observerId: 'observer',
      selectedAt: transfer.requiredSet.selectedAt, retiredAt: retirement.policy.retiredAt,
      documentThrough: retirement.policy.documentThrough, requiredSetSha256: transfer.requiredSetSha256,
      custodianKeys: (vector.custodians ?? d.custodians).map(id =>
        ({id, publicKeySpkiBase64: transfer.policy[id]})),
      observerPublicKeySpkiBase64: transfer.policy.observer,
      ...(vector.successorSet ? {successorSet: {sha256: '00'.repeat(32), selectedAt: transfer.requiredSet.selectedAt + 1,
        admittedNewItems: []}} : {})},
    requiredSetRaw: b64(transfer.requiredSetRawBase64), supplied,
    publicationPolicy: corpus.publicationPolicy,
    premises: vector.premises === null ? undefined : {...d.premises, ...vector.premises,
      ...(vector.logClock ? {headObservedAt: undefined, logClock: true} : {})},
    resolutionHead: head(headName, vector.mutateEntry),
    laterHeads: (vector.laterHeads ?? []).map(name => head(name))};
}

test('original custody-resolution corpus is pinned to the frozen transfer records', () => {
  assert.equal(corpus.format, 'original-custody-resolution-corpus-v1');
  assert.equal(vectors.format, 'original-custody-resolution-cases-v1');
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
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.expected === 'BOUNDED') {
    assert.ok(!Object.hasOwn(result, 'facts'));
    return;
  }
  assert.equal(result.custody.knowledgeThrough, vector.knowledgeThrough);
  assert.equal(result.facts.length, vector.facts);
  const c = result.custody;
  const policy = {profileId: c.profileId, requirements: [{role: c.role, subjectId: c.subjectId,
    scope: c.scope, sourceId: c.sourceId}]};
  for (const question of vector.history)
    assert.equal(assessHistory({stateAt: question.stateAt, knownAt: question.knownAt, policy,
      facts: result.facts}).decision, question.expected, JSON.stringify(question));
});
