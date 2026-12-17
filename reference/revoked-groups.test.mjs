import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {archiveTsaStatus} from './archive-tsa-status.mjs';
import {assessLongTermValues} from './cades-mtc.mjs';
import {resolveStatusHistory as resolveStatusHistoryAt} from './status-resolution.mjs';
// This corpus is evaluated after the tier A deadline (2026-12-02T00:00:00Z), and its publication and mirror
// signatures are Ed25519, made after that deadline. These tests check status semantics, so the relying party
// accepts those Ed25519 signatures for each evaluation: classicalDeadlines sets ed25519 to 2027-01-01T00:00:00Z,
// after the corpus's evaluatedAt. Tier B algorithms keep their defaults. classical-deadline.test.mjs checks the
// default gate on this kind of corpus.
const resolveStatusHistory = input => resolveStatusHistoryAt({...input, classicalDeadlines: {ed25519: 1798761600}});
import {DerError} from './der.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-revoked-groups.json');
const vectors = load('raw-revoked-groups-cases.json');
const mtc = load(corpus.corpora.mtc), responder = load(corpus.corpora.responder), tsa = load(corpus.corpora.tsa);
const tbr = load(corpus.corpora.toBeRevoked);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sourceId = 'revoked-groups-source';
const unix = s => Math.floor(Date.parse(s) / 1000);
const receipt = (id, at) => ({recordSha256: corpus.objects[id].sha256, observedAt: at, sourceId});

test('revokedGroups corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-revoked-groups-der-v1');
  assert.equal(vectors.format, 'original-revoked-groups-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  // The fixture CA and target are those of the toBeRevoked corpus.
  assert.equal(corpus.objects.ca.sha256, tbr.objects.ca.sha256);
  assert.equal(corpus.objects.target.sha256, tbr.objects.target.sha256);
});

// Draft 103: revokedGroups (ITU-T X.509 (10/2019) section 9.5.2.7) is read whatever its criticality, and toBeRevoked
// (section 9.5.2.6) on the negative-evidence and TSA paths; a group without invalidityDate gives an upper-bound time.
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
  if (item.form === 'long-term') {
    // Section 6.2 value checks with a signature timestamp at 2026-06-03T12:00:00Z (accuracy 1 s).
    const m = id => b64(mtc.objects[id].derBase64);
    const genTime = unix('2026-06-03T12:00:00Z');
    const timestamp = {tsaDer: b64(tsa.tsas.ecp256.certificate.base64), issuerDer: b64(tsa.tsas.ecp256.issuer.base64)};
    try {
      const value = assessLongTermValues({carried: [m('target'), m('ca'), timestamp.tsaDer, timestamp.issuerDer], certificateDer: m('target'), timestamp,
        records: [{kind: 'CRL', bytes: d(item.record)}], laterRecords: item.later ? [{kind: 'CRL', bytes: d(item.later)}] : [],
        stamp: {genTimeMicros: String(genTime * 1000000), accuracyMicros: '1000000', claimedUpperBoundMicros: String((genTime + 1) * 1000000)},
        lt: {issuerDer: m('ca'), evaluatedAt: unix('2026-06-05T00:00:00Z'), mtcPolicy: structuredClone(mtc.mtcPolicy),
          statusPolicy: {issuerSha256: mtc.objects.ca.sha256, sourceId, crlDistributionPoint: mtc.distributionPoint, compromiseMode: 'revocation-time-only'}}});
      return {decision: value.stateAtMicros ? 'CADES_LT_BOUND_CLAIMS' : 'NONE', reasons: []};
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      return {decision: 'FAILED', reasons: [error.code]};
    }
  }
  const tsaDer = b64(tsa.tsas.ecp256.certificate.base64), issuerDer = b64(tsa.tsas.ecp256.issuer.base64);
  if (item.form === 'tsa') {
    return assessRawTsaRetirement({responseDer: b64(tsa.retirementToken.base64), coveredDer: b64(tsa.covered.base64), tsaDer, issuerDer,
      crlDer: d(item.record), timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: tsa.policyOid, maxAccuracyMicros: 2000000},
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: corpus.objects[item.record].sha256, sourceId, observedAt: tsa.genTime + 900}, knownAt: tsa.genTime + 1200});
  }
  if (item.form === 'archive') {
    const micros = s => BigInt(s) * 1000000n, at = tsa.genTime + (item.stampAt ?? 1000);
    try {
      const status = archiveTsaStatus({admitted: [{tsaDer, issuerDer}], crls: [d(item.record)],
        stamps: [{tsa: 0, lowerMicros: micros(at), upperMicros: micros(at + 1)}]});
      return status.failure ? {decision: status.failure.decision, reasons: [status.failure.code]} : {decision: status.statuses[0].tsaStatus, reasons: []};
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      return {decision: 'UNSUPPORTED', reasons: [error.code]};
    }
  }
  return assessRawStatus({kind: 'CRL', recordDer: d(item.record), targetDer: d('target'), issuerDer: d('ca'), stateAt: item.stateAt ?? corpus.stateAt,
    knownAt: corpus.knownAt,
    ...(item.delta ? {deltaDer: d(item.delta), admittedDeltaReceipt: receipt(item.delta, corpus.knownAt)} : {}),
    ...(item.parts ? {reasonCrlDers: item.parts.map(d), admittedReasonReceipts: item.parts.map(p => receipt(p, corpus.knownAt))} : {}),
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only',
      ...(item.delta ? {deltaDistributionPoint: corpus.distributionPoint} : {})},
    admittedReceipt: receipt(item.record, corpus.knownAt)});
}
for (const vector of vectors.cases) test(vector.id, () => {
  const result = run(vector);
  if (vector.reason === undefined) {
    assert.equal(result.status ?? result.decision, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
  if (vector.revocationTime !== undefined) assert.equal(result.revocationTime, vector.revocationTime);
  if (vector.revocationReason !== undefined) assert.equal(result.reason, vector.revocationReason);
});

// Section 3.3.3: a group gives a revoked fact from its invalidityDate, or else from thisUpdate.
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
