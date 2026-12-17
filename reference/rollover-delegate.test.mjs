import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory as resolveStatusHistoryAt} from './status-resolution.mjs';
// This corpus is evaluated after the tier A deadline (2026-12-02T00:00:00Z), and its publication and mirror
// signatures are Ed25519, made after that deadline. These tests check status semantics, so the relying party
// accepts those Ed25519 signatures for each evaluation: classicalDeadlines sets ed25519 to 2027-01-01T00:00:00Z,
// after the corpus's evaluatedAt. Tier B algorithms keep their defaults. classical-deadline.test.mjs checks the
// default gate on this kind of corpus.
const resolveStatusHistory = input => resolveStatusHistoryAt({...input, classicalDeadlines: {ed25519: 1798761600}});

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-rollover-delegate.json');
const vectors = load('raw-rollover-delegate-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const b64 = value => Buffer.from(value, 'base64');
const sourceId = 'rollover-delegate-source';

test('rollover delegate corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-rollover-delegate-der-v1');
  assert.equal(vectors.format, 'original-rollover-delegate-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawStatus({kind: 'OCSP', recordDer: d(vector.record), targetDer: d('target'), issuerDer: d('ca'),
    ...(vector.responder ? {responderDer: d(vector.responder)} : {}), ...(vector.crl ? {responderCrlDer: d(vector.crl)} : {}),
    ...(vector.signer ? {ocspSignerDer: d(vector.signer)} : {}), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
      ...(vector.crl ? {responderCrlSha256: corpus.objects[vector.crl].sha256, responderCrlDistributionPoint: corpus.responderDistributionPoint} : {}),
      ...(vector.signer ? {ocspSignerSha256: corpus.objects[vector.admitted ?? vector.signer].sha256} : {})},
    admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: corpus.stateAt, sourceId}});
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// Section 3.3.3: a stream that names the new key selects delegates that either CA key issued.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const run = () => resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    ...(vector.signer ? {ocspSignerDer: d(vector.signer)} : {}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:8401', scope: 'issuer:fixture-ca',
      sourceId, kind: 'OCSP', compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects.ca.sha256,
      ...(vector.signer ? {ocspSignerSha256: corpus.objects[vector.signer].sha256} : {})},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.ok(result.facts.some(f => f.decision === 'ALLOW'));
});
