import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveStatusHistory} from './status-resolution.mjs';
import {assessHistory} from './history.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-status-resolution.json');
const vectors = load('raw-status-resolution-cases.json');
const sources = {'raw-status-der.json': load('raw-status-der.json'),
  'raw-mtc-status-der.json': load('raw-mtc-status-der.json')};
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function recordBytes(id) {
  const item = corpus.records[id];
  if (item.origin === 'created') return b64(item.derBase64);
  return b64(sources[item.origin].objects[item.object ?? id].derBase64);
}

function head(name, mutateEntry) {
  const item = corpus.heads[name];
  const entries = item.entryIds.map(recordBytes);
  if (mutateEntry !== undefined) entries[mutateEntry][40] ^= 1;
  return {entries, anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
    head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
    monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
}

function input(vector) {
  const d = vectors.defaults;
  const stream = vectors.streams[vector.stream ?? d.stream];
  const source = sources[stream.corpus];
  const premises = vector.premises === null ? undefined : {...d.premises, ...vector.premises};
  if (premises && vector.logClock) { delete premises.headObservedAt; premises.logClock = true; }
  const statusPolicy = {...stream.policy, ...vector.streamPolicy,
    issuerSha256: vector.issuerSha256 ?? source.objects[stream.issuer].sha256};
  return {targetDer: b64(source.objects[stream.target].derBase64),
    issuerDer: b64(source.objects[stream.issuer].derBase64),
    mtcPolicy: stream.mtc ? source.mtcPolicy : undefined,
    evaluatedAt: vector.evaluatedAt ?? d.evaluatedAt, statusPolicy,
    publicationPolicy: corpus.heads[vector.head ?? d.head].publicationPolicy ?? corpus.publicationPolicy,
    premises,
    resolutionHead: head(vector.head ?? d.head, vector.mutateEntry),
    laterHeads: (vector.laterHeads ?? []).map(name => head(name))};
}

test('original status-resolution corpus is pinned to its source records', () => {
  assert.equal(corpus.format, 'original-status-resolution-corpus-v1');
  assert.equal(vectors.format, 'original-status-resolution-cases-v1');
  for (const [id, item] of Object.entries(corpus.records)) {
    const bytes = recordBytes(id);
    if (item.bytes !== undefined) assert.equal(bytes.length, item.bytes, id);
    assert.equal(sha(bytes), item.sha256, id);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const run = () => resolveStatusHistory(input(vector));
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
  assert.equal(result.stream.knowledgeThrough, vector.knowledgeThrough);
  assert.equal(result.facts.length, vector.facts);
  const policy = {profileId: result.stream.profileId, requirements: [{role: result.stream.role,
    subjectId: result.stream.subjectId, scope: result.stream.scope, sourceId: result.stream.sourceId,
    targetSha256: sha(input(vector).targetDer)}]};
  const ask = (stateAt, knownAt) => assessHistory({stateAt, knownAt, policy,
    facts: result.facts}).decision;
  assert.equal(ask(vector.history.stateAt, vector.history.knownAt), vector.history.expected);
  // A held record is UNKNOWN within [holdTime, nextUpdate) and has no fact after it.
  if (vector.history.reason) assert.equal(assessHistory({stateAt: vector.history.stateAt, knownAt: vector.history.knownAt,
    policy, facts: result.facts}).reasons[0].code, vector.history.reason);
  if (vector.historyLater)
    assert.equal(ask(vector.history.stateAt, vector.historyLater.knownAt), vector.historyLater.expected);
});
