import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-expiry.json');
const vectors = load('raw-mtc-expiry-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sourceId = 'mtc-expiry-source';

test('MTC expiry corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-mtc-expiry-der-v1');
  assert.equal(vectors.format, 'original-mtc-expiry-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// The expiredCertsOnCRL and archiveCutoff rules, through the same functions, on the MTC paths.
function input(item) {
  if (item.form === 'responder') return {kind: 'OCSP', recordDer: d(item.record), targetDer: d('target-long'), issuerDer: d('ca'),
    responderDer: d('responder'), responderCrlDer: d(item.crl), stateAt: corpus.responderStateAt, knownAt: corpus.knownAt,
    mtcPolicy: structuredClone(corpus.mtcPolicy), policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
      responderCrlSha256: corpus.objects[item.crl].sha256, responderCrlDistributionPoint: corpus.responderDistributionPoint},
    admittedReceipt: {recordSha256: corpus.objects[item.record].sha256, observedAt: corpus.knownAt, sourceId}};
  return {kind: item.kind, recordDer: d(item.record), targetDer: d(item.target ?? 'target'), issuerDer: d('ca'), stateAt: corpus.stateAt,
    knownAt: corpus.knownAt, mtcPolicy: structuredClone(corpus.mtcPolicy), ...(item.crlIssuer ? {crlIssuerDer: d(item.crlIssuer)} : {}),
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
      ...(item.kind === 'CRL' ? {crlDistributionPoint: corpus.distributionPoint} : {}),
      ...(item.crlIssuer ? {crlIssuerSha256: corpus.objects[item.crlIssuer].sha256} : {})},
    admittedReceipt: {recordSha256: corpus.objects[item.record].sha256, observedAt: corpus.knownAt, sourceId}};
}
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawMtcStatus(input(vector));
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// Section 3.3.3 MTC streams, standalone and relative; the ALLOW bound is the certificate's notAfter, not the landmark time.
const relative = () => ({policy: structuredClone(corpus.relative.policy), landmarkPublication: b64(corpus.relative.publicationBase64),
  referenceCheckpoint: {treeSize: corpus.relative.reference.treeSize, rootHash: Buffer.from(corpus.relative.reference.rootHashHex, 'hex')},
  checkpointSignatures: corpus.relative.checkpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)})),
  subtreeConsistencyProof: Buffer.from(corpus.relative.consistencyHex, 'hex')});
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const result = resolveStatusHistory({targetDer: d(vector.relative ? 'rel-target' : 'target'), issuerDer: d(vector.relative ? 'rel-ca' : 'ca'),
    evaluatedAt: h.evaluatedAt, ...(vector.relative ? {relative: relative()} : {mtcPolicy: structuredClone(corpus.mtcPolicy)}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:281474976710656', scope: 'issuer:mtc-ca-81fd5901',
      sourceId, kind: vector.kind, ...(vector.kind === 'CRL' ? {crlDistributionPoint: corpus.distributionPoint} : {}),
      compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects[vector.relative ? 'rel-ca' : 'ca'].sha256},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (vector.expected === 'BOUNDED') {
    assert.equal(result.decision, 'BOUNDED');
    assert.equal(result.reason, vector.reason);
    return;
  }
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.equal(result.facts[0].decision, vector.decision);
  assert.equal(result.facts[0].stateFrom, vector.stateFrom);
  assert.equal(result.facts[0].stateUntil, vector.stateUntil);
});
