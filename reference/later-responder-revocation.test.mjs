import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus, assessRawStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-later-responder-revocation.json');
const vectors = load('raw-later-responder-revocation-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const {sourceId} = corpus;
const at = offset => corpus.producedAt + offset;

test('later responder revocation corpus records exact bytes', () => {
  assert.equal(corpus.format, 'later-responder-revocation-v1');
  assert.equal(vectors.format, 'later-responder-revocation-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// The certificates, the responder CRL and their admission for the path of a case: ordinary or mtc.
const inputs = vector => {
  const id = name => `${vector.path}-${name}`, mtc = vector.path === 'mtc';
  return {id, der: {targetDer: d(id('target')), issuerDer: d(id('issuer')), responderCrlDer: d(id(`crl-${vector.crl}`)),
    ...(vector.signer ? {ocspSignerDer: d(id('signer'))} : {}), ...(mtc ? {mtcPolicy: structuredClone(corpus.mtcPolicy)} : {})},
  policy: {issuerSha256: corpus.objects[id('issuer')].sha256, sourceId, compromiseMode: vector.compromiseMode ?? 'use-invalidity-date',
    responderCrlSha256: corpus.objects[id(`crl-${vector.crl}`)].sha256, responderCrlDistributionPoint: corpus.distributionPoint,
    ...(vector.signer ? {ocspSignerSha256: corpus.objects[id('signer')].sha256} : {})}, assess: mtc ? assessRawMtcStatus : assessRawStatus};
};

// Every time of a case is an offset in seconds from the producedAt of the corpus.
for (const vector of vectors.cases) test(vector.id, () => {
  const {id, der, policy, assess} = inputs(vector), record = id(`ocsp-${vector.record}`);
  const result = assess({kind: 'OCSP', recordDer: d(record), responderDer: d(id(vector.responder ?? 'responder')), ...der,
    stateAt: at(vector.stateAt), knownAt: at(vector.knownAt), policy,
    admittedReceipt: {recordSha256: corpus.objects[record].sha256, observedAt: at(vector.receiptAt), sourceId}});
  assert.equal(result.decision, vector.expected);
  assert.deepEqual(result.reasons, vector.reason ? [vector.reason] : []);
});

// A record of a stream that cannot be used ends the call with its code; otherwise the facts are compared.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const {der, policy} = inputs(vector), h = corpus.history;
  const head = name => {
    const item = h.heads[`${vector.path}-${name}`];
    return {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}};
  };
  const run = () => resolveStatusHistory({...der, evaluatedAt: at(vector.evaluatedAt),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: `target:${vector.path}`, scope: `issuer:${vector.path}`, kind: 'OCSP', ...policy},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: [sourceId], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: head(vector.head), ...(vector.laterHead ? {laterHeads: [head(vector.laterHead)]} : {})});
  if (vector.throws) return assert.throws(run, {code: vector.throws});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.deepEqual(result.facts.map(f => f.decision), vector.facts);
});
