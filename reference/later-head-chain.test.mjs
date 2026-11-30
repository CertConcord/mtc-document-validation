import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveAuthorityHistory} from './history-resolution.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-later-head-chain.json');
const vectors = load('raw-later-head-chain-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

function head(name) {
  const item = corpus.heads[name];
  return {entries: item.entryIds.map(id => b64(corpus.records[id].base64)), anchor: item.anchor,
    proof: Buffer.from(item.proofHex, 'hex'),
    head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
    monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
}

test('later head chain corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-later-head-chain-corpus-v1');
  assert.equal(vectors.format, 'original-later-head-chain-cases-v1');
  for (const [id, item] of Object.entries(corpus.records)) {
    assert.equal(b64(item.base64).length, item.bytes, id);
    assert.equal(sha(b64(item.base64)), item.sha256, id);
  }
});

// draft-77: the policy may forbid rotation or pin the next keys of the issuer stream.
function policy(vector) {
  const p = structuredClone(corpus.authorityPolicy);
  if (vector.rotationAllowed === false) delete p.requirements[0].rotationAllowed;
  if (vector.pin) p.requirements[0].rotationKeySha256s = vector.pin.map(k => corpus.publicKeySha256[k]);
  if (vector.allowedAlgorithms) p.requirements[0].allowedAlgorithms = vector.allowedAlgorithms;
  return p;
}

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'status') return statusCase(vector);
  const d = vectors.defaults;
  const run = () => resolveAuthorityHistory({document: b64(corpus.document.base64), stateAt: d.stateAt, knownAt: d.knownAt,
    evaluatedAt: d.evaluatedAt, authorityPolicy: policy(vector), premises: structuredClone(d.premises),
    publicationPolicy: corpus.publicationPolicy, resolutionHead: head(vector.head), laterHeads: (vector.laterHeads ?? []).map(head)});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  // The issuer stream's facts survive the rotation.
  assert.ok(result.facts.some(f => f.sourceId === 'issuer-registry-rotating' && f.decision === 'ALLOW'));
});

// Section 3.3.3 over the same chained-head rule: the fixture CA CRL stream of raw-status-resolution.json.
function statusCase(vector) {
  const st = corpus.status, source = load('raw-status-der.json');
  const statusHead = name => {
    const item = st.heads[name];
    return {entries: item.entryIds.map(id => b64(st.records[id].derBase64)), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
  };
  const run = () => resolveStatusHistory({targetDer: b64(source.objects.leaf.derBase64), issuerDer: b64(source.objects.ca.derBase64),
    evaluatedAt: st.Tc + 3600, statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:1000',
      scope: 'issuer:fixture-ca', sourceId: 'fixture-crl', kind: 'CRL', crlDistributionPoint: 'http://status.example.test/fixture.crl',
      compromiseMode: 'use-invalidity-date', issuerSha256: source.objects.ca.sha256},
    publicationPolicy: st.publicationPolicy, premises: {sourceRoster: ['fixture-crl'], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 100, headObservedAt: st.Ta + 122},
    resolutionHead: statusHead(vector.head), laterHeads: vector.laterHeads.map(statusHead)});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  assert.equal(run().decision, 'HISTORY_FACTS_RESOLVED');
}
