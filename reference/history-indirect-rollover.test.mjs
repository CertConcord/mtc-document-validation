import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {resolveStatusHistory as resolveStatusHistoryAt} from './status-resolution.mjs';
// This corpus is evaluated after the tier A deadline (2026-12-02T00:00:00Z), and its publication and mirror
// signatures are Ed25519, made after that deadline. These tests check status semantics, so the relying party
// accepts those Ed25519 signatures for each evaluation: classicalDeadlines sets ed25519 to 2027-01-01T00:00:00Z,
// after the corpus's evaluatedAt. Tier B algorithms keep their defaults. classical-deadline.test.mjs checks the
// default gate on this kind of corpus.
const resolveStatusHistory = input => resolveStatusHistoryAt({...input, classicalDeadlines: {ed25519: 1798761600}});

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const history = load('raw-history-indirect-rollover.json');
const corpus = load(history.corpus);
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const sourceId = 'indirect-rollover-source';

test('history indirect rollover heads name records of the indirect rollover corpus', () => {
  assert.equal(history.format, 'original-history-indirect-rollover-v1');
  for (const item of Object.values(history.history.heads)) for (const id of item.entryIds) assert.equal(sha(d(id)), corpus.objects[id].sha256);
});

// Draft 95: a section 3.3.3 stream that names an indirect CRL issuer's new key reads each CRL under its own key.
for (const vector of history.cases) test(vector.id, () => {
  const h = history.history, item = h.heads[vector.head];
  const run = () => resolveStatusHistory({targetDer: d('target'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    ...(vector.noCrlIssuer ? {} : {crlIssuerDer: d('crl-issuer')}), ...(vector.signer ? {crlIssuerSignerDer: d(vector.signer)} : {}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:7401', scope: 'issuer:fixture-ca',
      sourceId, kind: 'CRL', crlDistributionPoint: corpus.distributionPoint, compromiseMode: 'revocation-time-only',
      issuerSha256: corpus.objects.ca.sha256, ...(vector.noCrlIssuer ? {} : {crlIssuerSha256: corpus.objects['crl-issuer'].sha256}),
      ...(vector.signer ? {crlIssuerSignerSha256: corpus.objects[vector.admitted ?? vector.signer].sha256} : {})},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.ok(result.facts.some(f => f.decision === vector.decision));
});
