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
const corpus = load('raw-signer-critical.json');
const vectors = load('raw-signer-critical-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sourceId = 'signer-critical-source';

test('signer critical corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-signer-critical-der-v1');
  assert.equal(vectors.format, 'original-signer-critical-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// Section 2.2: the new-key CRL and OCSP signers, the indirect CRL issuer and its new-key signer refuse a critical extension their
// role does not read; they read basicConstraints, and a new OCSP key that issues a delegate must assert cA.
function run(item) {
  const record = d(item.record), o = corpus.objects;
  return assessRawStatus({kind: item.kind, recordDer: record, targetDer: d('target'), issuerDer: d('ca'), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    ...(item.crlSigner ? {crlSignerDer: d(item.crlSigner)} : {}), ...(item.ocspSigner ? {ocspSignerDer: d(item.ocspSigner)} : {}),
    ...(item.responder ? {responderDer: d(item.responder)} : {}), ...(item.crlIssuer ? {crlIssuerDer: d(item.crlIssuer)} : {}),
    ...(item.crlIssuerSigner ? {crlIssuerSignerDer: d(item.crlIssuerSigner)} : {}),
    policy: {issuerSha256: o.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
      ...(item.kind === 'CRL' ? {crlDistributionPoint: corpus.distributionPoint} : {}),
      ...(item.crlSigner ? {crlSignerSha256: o[item.crlSigner].sha256} : {}),
      ...(item.ocspSigner ? {ocspSignerSha256: o[item.ocspSigner].sha256} : {}),
      ...(item.crlIssuer ? {crlIssuerSha256: o[item.crlIssuer].sha256} : {}),
      ...(item.crlIssuerSigner ? {crlIssuerSignerSha256: o[item.crlIssuerSigner].sha256} : {})},
    admittedReceipt: {recordSha256: sha(record), observedAt: corpus.knownAt, sourceId}});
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

// Section 3.3.3: a stream naming the CA's new key tries it when the old key fails a signer rule, its privateKeyUsagePeriod included.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history;
  const result = resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca-period-ended'), ocspSignerDer: d('ocsp-new-key'), evaluatedAt: h.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:10201', scope: 'issuer:fixture-ca', sourceId, kind: 'OCSP',
      compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects['ca-period-ended'].sha256, ocspSignerSha256: corpus.objects['ocsp-new-key'].sha256},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true, publicationDeadlineSeconds: 60,
      headObservedAt: h.headObservedAt},
    resolutionHead: {entries: h.head.entryIds.map(d), anchor: h.head.anchor, proof: Buffer.from(h.head.proofHex, 'hex'),
      head: {raw: b64(h.head.head.rawBase64), signature: b64(h.head.head.signatureBase64)},
      monitor: {raw: b64(h.head.monitor.rawBase64), signature: b64(h.head.monitor.signatureBase64)}}});
  assert.equal(result.decision, vector.expected);
  assert.equal(result.facts[0].decision, vector.decision);
});
