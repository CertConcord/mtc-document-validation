import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-responder-crl.json');
const vectors = load('raw-responder-crl-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const b64 = value => Buffer.from(value, 'base64');
const sourceId = 'responder-crl-source';

test('responder CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-responder-crl-der-v1');
  assert.equal(vectors.format, 'original-responder-crl-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

const responderCrl = vector => vector.crl ? {responderCrlDer: d(vector.crl)} : {};
const responderPolicy = vector => vector.crl ? {responderCrlSha256: corpus.objects[vector.admitted ?? vector.crl].sha256,
  responderCrlDistributionPoint: vector.distributionPoint ?? corpus.distributionPoint} : {};
const check = (vector, result) => {
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
};

for (const vector of vectors.cases) test(vector.id, () => check(vector, assessRawStatus({kind: 'OCSP', recordDer: d('ocsp'),
  targetDer: d('target'), issuerDer: d('ca'), responderDer: d('responder'), ...responderCrl(vector),
  stateAt: corpus.stateAt, knownAt: corpus.knownAt,
  policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: vector.compromiseMode ?? 'use-invalidity-date',
    ...responderPolicy(vector)},
  admittedReceipt: {recordSha256: corpus.objects.ocsp.sha256, observedAt: corpus.stateAt, sourceId}})));

for (const vector of vectors.mtcCases) test(vector.id, () => check(vector, assessRawMtcStatus({kind: 'OCSP', recordDer: d('mtc-ocsp'),
  targetDer: d('mtc-target'), issuerDer: d('mtc-ca'), responderDer: d('mtc-responder'), ...responderCrl(vector),
  stateAt: corpus.mtcStateAt, knownAt: corpus.mtcKnownAt, mtcPolicy: structuredClone(corpus.mtcPolicy),
  policy: {issuerSha256: corpus.objects['mtc-ca'].sha256, sourceId, compromiseMode: 'use-invalidity-date', ...responderPolicy(vector)},
  admittedReceipt: {recordSha256: corpus.objects['mtc-ocsp'].sha256, observedAt: corpus.mtcStateAt, sourceId}})));

// Section 3.3.3: an MTC stream names the CA CRL that shows its carried responder's own status.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.head;
  const run = () => resolveStatusHistory({targetDer: d('mtc-target'), issuerDer: d('mtc-ca'), evaluatedAt: h.evaluatedAt,
    mtcPolicy: structuredClone(corpus.mtcPolicy), ...responderCrl(vector),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:281474976710656', scope: 'issuer:mtc-ca',
      sourceId, kind: 'OCSP', compromiseMode: 'use-invalidity-date', issuerSha256: corpus.objects['mtc-ca'].sha256, ...responderPolicy(vector)},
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
