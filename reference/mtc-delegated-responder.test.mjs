import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-delegated-responder.json');
const vectors = load('raw-mtc-delegated-responder-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const b64 = value => Buffer.from(value, 'base64');

test('delegated responder corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-mtc08-delegated-responder-der-v1');
  assert.equal(vectors.format, 'original-mtc08-delegated-responder-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(decode(id).length, item.bytes, id);
    assert.equal(sha(decode(id)), item.sha256, id);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const d = vectors.defaults;
  const result = assessRawMtcStatus({kind: vector.kind, recordDer: decode(vector.record), targetDer: decode(d.target),
    issuerDer: decode(d.issuer), ...(vector.responder ? {responderDer: decode(vector.responder)} : {}),
    stateAt: d.stateAt, knownAt: d.knownAt, mtcPolicy: structuredClone(corpus.mtcPolicy),
    policy: {issuerSha256: corpus.objects[d.issuer].sha256, sourceId: d.sourceId, compromiseMode: d.compromiseMode},
    admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: d.receiptAt, sourceId: d.sourceId}});
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// Section 3.3.3: the CA is tried first, then exactly one carried certificate as the delegate; issuer is
// the CA representation (one with digitalSignature lets the CA sign itself).
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const issuer = vector.issuer ?? 'ca-mldsa87';
  const run = () => resolveStatusHistory({targetDer: decode('target'), issuerDer: decode(issuer),
    evaluatedAt: h.evaluatedAt, mtcPolicy: structuredClone(corpus.mtcPolicy),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:281474976710656',
      scope: 'issuer:mtc-ca', sourceId: 'mtc-ocsp', kind: 'OCSP', compromiseMode: 'use-invalidity-date',
      issuerSha256: corpus.objects[issuer].sha256},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: ['mtc-ocsp'], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(decode), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.ok(result.facts.some(f => f.decision === 'ALLOW'));
});
