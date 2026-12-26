import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-responder-key.json');
const vectors = load('raw-responder-key-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const {sourceId} = corpus;
const at = offset => corpus.producedAt + offset;
// JUNK is a member that is not a certificate; NOT-A-BUFFER one that is not a Buffer.
const member = id => id === 'JUNK' ? Buffer.from('3000', 'hex') : id === 'NOT-A-BUFFER' ? id : d(`cert-${id}`);

test('responder key corpus records exact bytes', () => {
  assert.equal(corpus.format, 'responder-key-v1');
  assert.equal(vectors.format, 'responder-key-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// Expectations of this merged file that a later rule replaces, by id; the vector bytes stay. A certificate that does not verify
// takes no place among the other certificates of the key (profile section P1.2.7), so the revocation of b, or of a, behind
// sixteen certificates j1 to j16 that do not verify is read: a positive result becomes a refusal. The cases
// x-junk16-then-b and hx-junk16-then-a of raw-lt-responder-key-cases.json hold the same inputs.
const SUPERSEDED = {
  'candidate-seventeenth-not-read': {expected: 'REJECTED', reason: 'RESPONDER_REVOKED', note: undefined},
  'history-candidate-seventeenth-not-read': {throws: 'RESPONDER_REVOKED', facts: undefined}};
test('superseded expectations name cases of this file', () => {
  const ids = new Set([...vectors.cases, ...vectors.historyCases].map(v => v.id));
  for (const id of Object.keys(SUPERSEDED)) assert.ok(ids.has(id), id);
});
const current = vector => SUPERSEDED[vector.id] ? {...vector, ...SUPERSEDED[vector.id]} : vector;

const policyOf = crl => ({issuerSha256: corpus.objects.issuer.sha256, sourceId, compromiseMode: 'use-invalidity-date',
  ...(crl ? {responderCrlSha256: corpus.objects[`crl-${crl}`].sha256, responderCrlDistributionPoint: corpus.distributionPoint} : {})});

// Every time of a case is an offset in seconds from the producedAt of the corpus.
for (const vector of vectors.cases.map(current)) test(vector.id, () => {
  const record = `ocsp-${vector.record}`;
  const run = () => assessRawStatus({kind: 'OCSP', recordDer: d(record), targetDer: d('target'), issuerDer: d('issuer'),
    responderDer: d(`cert-${vector.responder}`), ...(vector.crl ? {responderCrlDer: d(`crl-${vector.crl}`)} : {}),
    ...(vector.keysValue !== undefined ? {responderKeyCertificates: vector.keysValue}
      : vector.responderKeyCertificates ? {responderKeyCertificates: vector.responderKeyCertificates.map(member)} : {}),
    stateAt: at(vectors.stateAt), knownAt: at(vectors.stateAt), policy: policyOf(vector.crl),
    admittedReceipt: {recordSha256: corpus.objects[record].sha256, observedAt: at(vector.receiptAt), sourceId}});
  if (vector.throws) return assert.throws(run, {code: vector.throws});
  const result = run();
  assert.equal(result.decision, vector.expected);
  assert.deepEqual(result.reasons, vector.reason ? [vector.reason] : []);
});

// A record of a stream that cannot be used ends the call with its code; otherwise the facts are compared.
for (const vector of vectors.historyCases.map(current)) test(vector.id, () => {
  const item = corpus.history.heads[vector.head], h = corpus.history;
  const head = {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
    head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
    monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
  const run = () => resolveStatusHistory({targetDer: d('target'), issuerDer: d('issuer'),
    ...(vector.crl ? {responderCrlDer: d(`crl-${vector.crl}`)} : {}),
    ...(vector.responderCertificates ? {responderCertificates: vector.responderCertificates.map(id => d(`cert-${id}`))} : {}),
    evaluatedAt: at(vectors.stateAt),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'target:responder-key', scope: 'issuer:responder-key',
      kind: 'OCSP', ...policyOf(vector.crl)},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt}, resolutionHead: head});
  if (vector.throws) return assert.throws(run, {code: vector.throws});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.deepEqual(result.facts.map(f => f.decision), vector.facts);
});
