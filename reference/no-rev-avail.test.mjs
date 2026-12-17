import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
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
const corpus = load('raw-no-rev-avail.json');
const vectors = load('raw-no-rev-avail-cases.json');
const mtc = load(corpus.corpora.mtc), tsa = load(corpus.corpora.tsa);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const m = id => b64(mtc.objects[id].derBase64);
const sourceId = 'no-rev-avail-source';
const unix = s => Math.floor(Date.parse(s) / 1000);
const receipt = (bytes, at) => ({recordSha256: sha(bytes), observedAt: at, sourceId});

test('noRevAvail corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-no-rev-avail-der-v1');
  assert.equal(vectors.format, 'original-no-rev-avail-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// Draft 105: a certificate carrying noRevAvail (RFC 9608) gets no GOOD from a CRL or OCSP response on the positive paths, as
// a status target, a delegated responder whose status a CRL shows, or a TSA; a revocation still decides.
function run(item) {
  if (item.form === 'mtc') {
    return assessRawMtcStatus({kind: item.kind, recordDer: d(item.record), targetDer: d('mtc-target-no-rev-avail'), issuerDer: m('ca'),
      stateAt: unix('2026-06-05T12:00:00Z'), knownAt: unix('2026-06-06T00:00:00Z'), mtcPolicy: structuredClone(mtc.mtcPolicy),
      ...(item.negativeEvidence ? {negativeEvidence: true} : {}),
      policy: {issuerSha256: mtc.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
        ...(item.kind === 'CRL' ? {crlDistributionPoint: mtc.distributionPoint} : {})},
      admittedReceipt: receipt(d(item.record), unix('2026-06-06T00:00:00Z'))});
  }
  if (item.form === 'long-term') {
    const genTime = unix('2026-06-04T12:00:00Z');
    const timestamp = {tsaDer: b64(tsa.tsas.ecp256.certificate.base64), issuerDer: b64(tsa.tsas.ecp256.issuer.base64)};
    try {
      const value = assessLongTermValues({carried: [d('mtc-target-no-rev-avail'), m('ca'), timestamp.tsaDer, timestamp.issuerDer],
        certificateDer: d('mtc-target-no-rev-avail'), timestamp, records: [{kind: 'OCSP', bytes: d(item.record)}], laterRecords: [],
        stamp: {genTimeMicros: String(genTime * 1000000), accuracyMicros: '1000000', claimedUpperBoundMicros: String((genTime + 1) * 1000000)},
        lt: {issuerDer: m('ca'), evaluatedAt: unix('2026-06-05T12:00:00Z'), mtcPolicy: structuredClone(mtc.mtcPolicy),
          statusPolicy: {issuerSha256: mtc.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only'}}});
      return {decision: value.stateAtMicros ? 'CADES_LT_BOUND_CLAIMS' : 'NONE', reasons: []};
    } catch (error) {
      if (!(error instanceof DerError)) throw error;
      return {decision: 'FAILED', reasons: [error.code]};
    }
  }
  if (item.form === 'responder') {
    const ocsp = d(`ocsp-by-${item.responder}`);
    return assessRawStatus({kind: 'OCSP', recordDer: ocsp, targetDer: d('target-plain'), issuerDer: d('ca'), responderDer: d(item.responder),
      ...(item.nocheck ? {} : {responderCrlDer: d('crl-complete')}), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
      policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
        ...(item.nocheck ? {} : {responderCrlSha256: corpus.objects['crl-complete'].sha256, responderCrlDistributionPoint: corpus.distributionPoint})},
      admittedReceipt: receipt(ocsp, corpus.knownAt)});
  }
  if (item.form === 'tsa') {
    const tsaDer = d(item.tsa), issuerDer = d('tsa-issuer'), record = d(item.record);
    return assessRawTsaRetirement({responseDer: d(`token-${item.tsa}`), coveredDer: b64(tsa.covered.base64), tsaDer, issuerDer,
      ...(item.ocsp ? {ocspDer: record} : {crlDer: record}),
      timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: tsa.policyOid, maxAccuracyMicros: 2000000},
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: item.ocsp ? 'DIRECT_ISSUER_OCSP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(record), sourceId, observedAt: tsa.genTime + 900}, knownAt: tsa.genTime + 1200});
  }
  return assessRawStatus({kind: item.kind, recordDer: d(item.record), targetDer: d(item.target), issuerDer: d('ca'), stateAt: corpus.stateAt,
    knownAt: corpus.knownAt, policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
      ...(item.kind === 'CRL' ? {crlDistributionPoint: corpus.distributionPoint} : {})},
    admittedReceipt: receipt(d(item.record), corpus.knownAt)});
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
});

// Section 3.3.3: no record gives a noRevAvail target an ALLOW fact; a revocation gives DENY.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const result = resolveStatusHistory({targetDer: d('target-no-rev-avail'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:10502', scope: 'issuer:fixture-ca',
      sourceId, kind: 'OCSP', compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects.ca.sha256},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  assert.equal(result.decision, vector.expected);
  if (vector.expected === 'BOUNDED') assert.equal(result.reason, vector.reason);
  else assert.equal(result.facts[0].decision, vector.decision);
});
