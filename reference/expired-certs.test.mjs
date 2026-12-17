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
const corpus = load('raw-expired-certs.json');
const vectors = load('raw-expired-certs-cases.json');
const responderCorpus = load(corpus.responderCorpus);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const r = id => b64(responderCorpus.objects[id].derBase64);
const sourceId = 'expired-certs-source';

test('expired certs corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-expired-certs-der-v1');
  assert.equal(vectors.format, 'original-expired-certs-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, responderCorpus.objects.ca.sha256);
});

// Draft 99: a CRL issued after a certificate's notAfter speaks for it only with expiredCertsOnCRL at or before that
// notAfter (ITU-T X.509 (10/2019) CertificateExtensions, id-ce 60); a listed entry decides in any case.
for (const vector of vectors.cases) test(vector.id, () => {
  const input = vector.form === 'responder'
    ? {kind: 'OCSP', recordDer: r('ocsp'), targetDer: r('target'), issuerDer: r('ca'), responderDer: r('responder'),
      responderCrlDer: d(vector.crl), stateAt: responderCorpus.stateAt, knownAt: responderCorpus.knownAt,
      policy: {issuerSha256: responderCorpus.objects.ca.sha256, sourceId: 'responder-crl-source', compromiseMode: 'use-invalidity-date',
        responderCrlSha256: corpus.objects[vector.crl].sha256, responderCrlDistributionPoint: responderCorpus.distributionPoint},
      admittedReceipt: {recordSha256: responderCorpus.objects.ocsp.sha256, observedAt: responderCorpus.stateAt, sourceId: 'responder-crl-source'}}
    : {kind: 'CRL', recordDer: d(vector.record), targetDer: d(vector.target), issuerDer: d('ca'), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
      ...(vector.crlIssuer ? {crlIssuerDer: d(vector.crlIssuer)} : {}),
      policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only',
        ...(vector.crlIssuer ? {crlIssuerSha256: corpus.objects[vector.crlIssuer].sha256} : {})},
      admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: corpus.knownAt, sourceId}};
  const result = assessRawStatus(input);
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// Section 3.3.3: a stream evaluated after the target expired; a final CRL kept complete for the target gives an ALLOW
// fact over the target's validity only, and one that may have dropped it is no evidence.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const result = resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:9901', scope: 'issuer:fixture-ca',
      sourceId, kind: 'CRL', crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects.ca.sha256},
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
  if (vector.stateUntil !== undefined) {
    assert.equal(result.facts[0].stateFrom, vector.stateFrom);
    assert.equal(result.facts[0].stateUntil, vector.stateUntil);
  }
});
