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
const clock = JSON.parse(readFileSync(new URL('../vectors/raw-log-clock.json', import.meta.url)));
const tsaCorpus = JSON.parse(readFileSync(new URL(`../vectors/${clock.timestampPolicy.corpus}`, import.meta.url)));
const tsaDer = id => b64(tsaCorpus.objects[id].base64);
const tsa = tsaDer(clock.timestampPolicy.tsa), tsaIssuer = tsaDer(clock.timestampPolicy.issuer);
function headTimestamp(name) {
  const item = clock.timestamps[name];
  return {responseDer: b64(item.responseBase64), requestDer: b64(item.requestBase64), tsaDer: tsa,
    issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer), tsaSha256: sha(tsa),
      policyOid: clock.timestampPolicy.policyOid, maxAccuracyMicros: clock.timestampPolicy.maxAccuracyMicros}};
}

function head(name, mutateEntry) {
  const item = name === 'future' ? clock.futureHead : corpus.heads[name];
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
  if (premises && vector.logClock) {
    premises.logClock = true;
    if (!vector.bothClocks) delete premises.headObservedAt;
  }
  const authorityPolicy = structuredClone(corpus.authorityPolicy);
  if (vector.wrongKey) authorityPolicy.requirements.find(r => r.sourceId === vector.wrongKey)
    .publicKeySpkiBase64 = otherKey;
  return {document: vector.otherDocument ? Buffer.from('another document\n') : b64(corpus.document.base64),
    stateAt: d.stateAt, knownAt: d.knownAt, evaluatedAt: vector.evaluatedAt ?? d.evaluatedAt,
    authorityPolicy, premises,
    publicationPolicy: vector.head === 'future' ? clock.futureHead.publicationPolicy : corpus.publicationPolicy,
    ...(vector.headTimestamp ? {headTimestamp: headTimestamp(vector.headTimestamp)} : {}),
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
  const expectedPremises = {...vectors.defaults.premises, ...vector.premises};
  if (vector.logClock) { delete expectedPremises.headObservedAt; expectedPremises.logClock = true; }
  assert.deepEqual(result.premises, expectedPremises);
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
