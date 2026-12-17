import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory as resolveStatusHistoryAt} from './status-resolution.mjs';
// This corpus is evaluated after the tier A deadline (2026-12-02T00:00:00Z). Its Ed25519 publication and mirror
// signatures count only with post-quantum evidence bound before that deadline, which the archive is taken to retain.
const resolveStatusHistory = input => resolveStatusHistoryAt({...input,
  classicalCoverage: () => ({coverUpperBound: 1796169599})});

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-cutoff.json');
const vectors = load('raw-archive-cutoff-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sourceId = 'archive-cutoff-source';

test('archive cutoff corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-archive-cutoff-der-v1');
  assert.equal(vectors.format, 'original-archive-cutoff-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, load('raw-status-der.json').objects.ca.sha256);
});

// Draft 100: an OCSP response produced after the target's notAfter speaks for it only with an archiveCutoff in its
// singleExtensions at or before that notAfter (RFC 6960 section 4.4.4); a revoked response decides in any case.
for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawStatus({kind: 'OCSP', recordDer: d(vector.record), targetDer: d('target'), issuerDer: d('ca'),
    stateAt: corpus.stateAt, knownAt: corpus.knownAt, policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only'},
    admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: corpus.knownAt, sourceId}});
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// Section 3.3.3: an OCSP stream evaluated after the target expired; archiveCutoff never raises knowledgeThrough.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const result = resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:10001', scope: 'issuer:fixture-ca',
      sourceId, kind: 'OCSP', compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects.ca.sha256},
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
  const fact = result.facts[0];
  assert.equal(fact.decision, vector.decision);
  if (vector.stateUntil !== undefined) {
    assert.equal(fact.stateFrom, vector.stateFrom);
    assert.equal(fact.stateUntil, vector.stateUntil);
  }
  if (vector.knowledgeThrough !== undefined) assert.equal(fact.knowledgeThrough, vector.knowledgeThrough);
});
