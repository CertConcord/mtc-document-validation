import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveAuthorityHistory} from './history-resolution.mjs';
import {assessHistory} from './history.mjs';

const corpus = JSON.parse(readFileSync(new URL('../vectors/raw-history-resolution.json', import.meta.url)));
const vectors = JSON.parse(readFileSync(new URL('../vectors/raw-history-resolution-cases.json', import.meta.url)));
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const otherKey = corpus.publicationPolicy.monitorPublicKeySpkiBase64;

function head(name, mutateEntry) {
  const item = corpus.heads[name];
  const entries = item.entryIds.map(id => b64(corpus.records[id].base64));
  if (mutateEntry !== undefined) entries[mutateEntry][10] ^= 1;
  return {entries, anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
    head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
    monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
}

function input(vector) {
  const d = vectors.defaults;
  let premises = vector.premises === null ? undefined : {...d.premises, ...vector.premises};
  if (premises && vector.omitPremise) delete premises[vector.omitPremise];
  const authorityPolicy = structuredClone(corpus.authorityPolicy);
  if (vector.wrongKey) authorityPolicy.requirements.find(r => r.sourceId === vector.wrongKey)
    .publicKeySpkiBase64 = otherKey;
  return {document: vector.otherDocument ? Buffer.from('another document\n') : b64(corpus.document.base64),
    stateAt: d.stateAt, knownAt: d.knownAt, evaluatedAt: d.evaluatedAt, authorityPolicy,
    publicationPolicy: corpus.publicationPolicy, premises,
    resolutionHead: head(vector.head ?? d.head, vector.mutateEntry),
    laterHeads: (vector.laterHeads ?? []).map(name => head(name))};
}

test('original history-resolution corpus is pinned and internally consistent', () => {
  assert.equal(corpus.format, 'original-history-resolution-corpus-v1');
  assert.equal(vectors.format, 'original-history-resolution-cases-v1');
  for (const [id, item] of Object.entries(corpus.records)) {
    const bytes = b64(item.base64);
    assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
  assert.equal(sha(b64(corpus.document.base64)), corpus.document.sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const run = () => resolveAuthorityHistory(input(vector));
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
  assert.deepEqual(result.premises, {...vectors.defaults.premises, ...vector.premises});
  for (const stream of result.streams) {
    assert.equal(stream.sealThrough, 205);
    assert.equal(stream.knowledgeThrough, vector.knowledgeThrough);
  }
  assert.ok(result.facts.every(f => f.knowledgeThrough === vector.knowledgeThrough));
  const history = assessHistory({stateAt: vectors.defaults.stateAt,
    knownAt: vectors.defaults.knownAt, facts: result.facts,
    policy: {profileId: corpus.authorityPolicy.profileId,
      requirements: result.streams.map(s => ({role: s.role, subjectId: s.subjectId,
        scope: s.scope, sourceId: s.sourceId}))}});
  assert.equal(history.decision, vector.history);
});
