import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveStatusHistory as resolveStatusHistoryAt} from './status-resolution.mjs';
// This corpus is evaluated after the tier A deadline (2026-12-02T00:00:00Z). Its Ed25519 publication and mirror
// signatures count only with post-quantum evidence bound before that deadline, which the archive is taken to retain.
const resolveStatusHistory = input => resolveStatusHistoryAt({...input,
  classicalCoverage: () => ({coverUpperBound: 1796169599})});

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ordinary-history-delegate.json');
const vectors = load('raw-ordinary-history-delegate-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const b64 = value => Buffer.from(value, 'base64');
const sourceId = 'ordinary-ocsp';

test('ordinary history delegate corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-ordinary-history-delegate-der-v1');
  assert.equal(vectors.format, 'original-ordinary-history-delegate-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

// Section 3.3.3 on an ordinary stream: the CA is tried first, then exactly one carried delegate.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  // mtc: the MTC stream of raw-responder-crl.json's CA and target, its head issued in June 2026.
  const mtc = vector.mtc === true;
  const run = () => resolveStatusHistory({targetDer: d(mtc ? 'mtc-target' : 'target'), issuerDer: d(mtc ? 'mtc-ca' : 'ca'),
    evaluatedAt: mtc ? corpus.mtcEvaluatedAt : h.evaluatedAt, ...(mtc ? {mtcPolicy: structuredClone(corpus.mtcPolicy)} : {}),
    ...(vector.crl ? {responderCrlDer: d(vector.crl)} : {}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:8101', scope: 'issuer:fixture-ca',
      sourceId, kind: 'OCSP', compromiseMode: 'use-invalidity-date', issuerSha256: corpus.objects[mtc ? 'mtc-ca' : 'ca'].sha256,
      ...(vector.crl ? {responderCrlSha256: corpus.objects[vector.crl].sha256, responderCrlDistributionPoint: corpus.distributionPoint} : {})},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: mtc ? corpus.mtcHeadObservedAt : h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.ok(result.facts.some(f => f.decision === 'ALLOW'));
});
