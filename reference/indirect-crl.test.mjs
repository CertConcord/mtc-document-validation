import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory as resolveStatusHistoryAt} from './status-resolution.mjs';
// This corpus is evaluated after the tier A deadline (2026-12-02T00:00:00Z), and its publication and mirror
// signatures are Ed25519, made after that deadline. These tests check status semantics, so the relying party
// accepts those Ed25519 signatures for each evaluation: classicalDeadlines sets ed25519 to 2027-01-01T00:00:00Z,
// after the corpus's evaluatedAt. Tier B algorithms keep their defaults. classical-deadline.test.mjs checks the
// default gate on this kind of corpus.
const resolveStatusHistory = input => resolveStatusHistoryAt({...input, classicalDeadlines: {ed25519: 1798761600}});

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-indirect-crl.json');
const vectors = load('raw-indirect-crl-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const b64 = value => Buffer.from(value, 'base64');
const sourceId = 'indirect-crl-source';

test('indirect CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-indirect-crl-der-v1');
  assert.equal(vectors.format, 'original-indirect-crl-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  // The CA is the fixture CA of raw-status-der.json.
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawStatus({kind: 'CRL', recordDer: d(vector.record), targetDer: d(vector.target), issuerDer: d('ca'),
    crlIssuerDer: d(vector.crlIssuer), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    ...(vector.delta ? {deltaDer: d(vector.delta)} : {}),
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint,
      ...(vector.delta ? {deltaDistributionPoint: corpus.distributionPoint} : {}), compromiseMode: 'revocation-time-only',
      crlIssuerSha256: corpus.objects[vector.admittedCrlIssuer ?? vector.crlIssuer].sha256},
    admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: corpus.stateAt, sourceId}});
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// The MTC path does not take an indirect CRL issuer in this draft.
test('indirect CRL issuer on the MTC path is unsupported', () => {
  const mtc = load('raw-mtc-status-mldsa.json'), m = load('raw-mtc-status-mldsa-cases.json').defaults;
  const md = id => Buffer.from(mtc.objects[id].derBase64, 'base64');
  const result = assessRawMtcStatus({kind: 'CRL', recordDer: md('crl87-revoked'), targetDer: md(m.target), issuerDer: md(m.issuer),
    crlIssuerDer: d('crl-issuer'), stateAt: m.stateAt, knownAt: m.knownAt, mtcPolicy: structuredClone(mtc.mtcPolicies[m.ca]),
    policy: {issuerSha256: mtc.objects[m.issuer].sha256, sourceId: m.sourceId, crlDistributionPoint: m.crlDistributionPoint,
      compromiseMode: m.compromiseMode, crlIssuerSha256: corpus.objects['crl-issuer'].sha256},
    admittedReceipt: {recordSha256: mtc.objects['crl87-revoked'].sha256, observedAt: m.receiptAt, sourceId: m.sourceId}});
  assert.equal(result.decision, 'UNSUPPORTED');
  assert.equal(result.reasons[0], 'CRL_INDIRECT_UNSUPPORTED');
});

// Section 3.3.3: an indirect CRL stream names its CRL issuer.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const run = () => resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    ...(vector.withoutCrlIssuer ? {} : {crlIssuerDer: d('crl-issuer')}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:indirect-target', scope: 'issuer:fixture-ca',
      sourceId, kind: 'CRL', crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only',
      issuerSha256: corpus.objects.ca.sha256, ...(vector.withoutCrlIssuer ? {} : {crlIssuerSha256: corpus.objects['crl-issuer'].sha256})},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (!['HISTORY_FACTS_RESOLVED', 'BOUNDED'].includes(vector.expected)) return assert.throws(run, {code: vector.expected});
  const result = run();
  assert.equal(result.decision, vector.expected);
  if (vector.expected === 'BOUNDED') return assert.equal(result.reason, vector.reason);
  assert.ok(result.facts.some(f => f.decision === vector.decision));
});
