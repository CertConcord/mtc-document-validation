import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {resolveStatusHistory as resolveStatusHistoryAt} from './status-resolution.mjs';
// This corpus is evaluated after the tier A deadline (2026-12-02T00:00:00Z), and its publication and mirror
// signatures are Ed25519, made after that deadline. These tests check status semantics, so the relying party
// accepts those Ed25519 signatures for each evaluation: classicalDeadlines sets ed25519 to 2027-01-01T00:00:00Z,
// after the corpus's evaluatedAt. Tier B algorithms keep their defaults. classical-deadline.test.mjs checks the
// default gate on this kind of corpus.
const resolveStatusHistory = input => resolveStatusHistoryAt({...input, classicalDeadlines: {ed25519: 1798761600}});

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-to-be-revoked.json');
const vectors = load('raw-to-be-revoked-cases.json');
const mtc = load(corpus.corpora.mtc), responder = load(corpus.corpora.responder), tsa = load(corpus.corpora.tsa);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sourceId = 'to-be-revoked-source';
const unix = s => Math.floor(Date.parse(s) / 1000);
const receipt = (id, at) => ({recordSha256: corpus.objects[id].sha256, observedAt: at, sourceId});

test('toBeRevoked corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-to-be-revoked-der-v1');
  assert.equal(vectors.format, 'original-to-be-revoked-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// Draft 102: toBeRevoked (ITU-T X.509 (10/2019) section 9.5.2.6) is applied on the ordinary and MTC single-CRL paths and
// refused on every other CRL path; it is never ignored. Draft 103 reads it on the negative-evidence and TSA paths, and reads
// revokedGroups (section 9.5.2.7), here a name subtree it cannot evaluate.
function run(item) {
  if (item.form === 'mtc') {
    const m = id => b64(mtc.objects[id].derBase64);
    return assessRawMtcStatus({kind: 'CRL', recordDer: d(item.record), targetDer: m('target'), issuerDer: m('ca'), stateAt: unix('2026-06-05T00:00:00Z'),
      knownAt: unix('2026-06-06T00:00:00Z'), mtcPolicy: structuredClone(mtc.mtcPolicy), ...(item.negativeEvidence ? {negativeEvidence: true} : {}),
      policy: {issuerSha256: mtc.objects.ca.sha256, sourceId, crlDistributionPoint: mtc.distributionPoint, compromiseMode: 'revocation-time-only'},
      admittedReceipt: receipt(item.record, unix('2026-06-06T00:00:00Z'))});
  }
  if (item.form === 'responder') {
    const r = id => b64(responder.objects[id].derBase64);
    return assessRawStatus({kind: 'OCSP', recordDer: r('ocsp'), targetDer: r('target'), issuerDer: r('ca'), responderDer: r('responder'),
      responderCrlDer: d(item.record), stateAt: responder.stateAt, knownAt: responder.knownAt,
      policy: {issuerSha256: responder.objects.ca.sha256, sourceId: 'responder-crl-source', compromiseMode: 'use-invalidity-date',
        responderCrlSha256: corpus.objects[item.record].sha256, responderCrlDistributionPoint: responder.distributionPoint},
      admittedReceipt: {recordSha256: responder.objects.ocsp.sha256, observedAt: responder.stateAt, sourceId: 'responder-crl-source'}});
  }
  if (item.form === 'tsa') {
    const tsaDer = b64(tsa.tsas.ecp256.certificate.base64), issuerDer = b64(tsa.tsas.ecp256.issuer.base64);
    return assessRawTsaRetirement({responseDer: b64(tsa.retirementToken.base64), coveredDer: b64(tsa.covered.base64), tsaDer, issuerDer,
      crlDer: d(item.record), timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: tsa.policyOid, maxAccuracyMicros: 2000000},
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: corpus.objects[item.record].sha256, sourceId, observedAt: tsa.genTime + 900}, knownAt: tsa.genTime + 1200});
  }
  return assessRawStatus({kind: 'CRL', recordDer: d(item.record), targetDer: d('target'), issuerDer: d('ca'), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    ...(item.delta ? {deltaDer: d(item.delta), admittedDeltaReceipt: receipt(item.delta, corpus.knownAt)} : {}),
    ...(item.parts ? {reasonCrlDers: item.parts.map(d), admittedReasonReceipts: item.parts.map(p => receipt(p, corpus.knownAt))} : {}),
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only',
      ...(item.delta ? {deltaDistributionPoint: corpus.distributionPoint} : {})},
    admittedReceipt: receipt(item.record, corpus.knownAt)});
}
for (const vector of vectors.cases) test(vector.id, () => {
  const result = run(vector);
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status ?? result.decision, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// Section 3.3.3: a group in force gives a revoked fact from its revocationTime; a notice adds none.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const result = resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:10201', scope: 'issuer:fixture-ca',
      sourceId, kind: 'CRL', crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects.ca.sha256},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  assert.equal(result.decision, vector.expected);
  assert.equal(result.facts[0].decision, vector.decision);
  assert.equal(result.facts[0].stateFrom, vector.stateFrom);
});
