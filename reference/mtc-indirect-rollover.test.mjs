import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-indirect-rollover.json');
const vectors = load('raw-mtc-indirect-rollover-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const inp = corpus.inputs;
const sourceId = 'mtc-indirect-rollover-source';
const reference = () => ({treeSize: inp.reference.treeSize, rootHash: Buffer.from(inp.reference.rootHashHex, 'hex')});
const signatures = () => inp.checkpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)}));

test('MTC indirect rollover corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-mtc-indirect-rollover-der-v1');
  assert.equal(vectors.format, 'original-mtc-indirect-rollover-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// Draft 95: the new key of an MTC indirect CRL issuer, proven as a delegate in the CRL-issuer role with its own proof
// inputs, then admitted under the draft-88 rules; each CRL read under the key whose MTC-profile signature verifies.
function input(vector) {
  const role = vector.role ?? 'crlIssuerSigner';
  const value = {kind: 'CRL', recordDer: d(vector.record), targetDer: d(vector.target === 'relative' ? 'target-relative' : 'target-standalone'),
    issuerDer: d('ca'), crlIssuerDer: d(vector.crlIssuer), ...(vector.signer ? {[`${role}Der`]: d(vector.signer)} : {}),
    stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint,
      compromiseMode: 'revocation-time-only', crlIssuerSha256: corpus.objects[vector.crlIssuer].sha256,
      ...(vector.signer ? {[`${role}Sha256`]: corpus.objects[vector.admitted ?? vector.signer].sha256} : {})},
    admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: corpus.receiptAt, sourceId},
    ...(vector.target === 'relative' ? {relative: {policy: structuredClone(inp.relativePolicy), landmarkPublication: b64(inp.publication),
      referenceCheckpoint: reference(), checkpointSignatures: signatures(), subtreeConsistencyProof: Buffer.from(inp.targetConsistencyHex, 'hex')}}
      : {mtcPolicy: structuredClone(inp.standalonePolicy)})};
  if (vector.crlIssuerProof) value.crlIssuerMtcPolicy = structuredClone(inp[vector.crlIssuerProof]);
  if (vector.signerProof) value.crlIssuerSignerMtcPolicy = structuredClone(inp[vector.signerProof]);
  if (vector.signerRelative) value.crlIssuerSignerRelative = {referenceCheckpoint: reference(), checkpointSignatures: signatures(),
    subtreeConsistencyProof: Buffer.from(inp.issuerConsistencyHex, 'hex'),
    ...(vector.signerRelative === 'relative-own' ? {policy: structuredClone(inp.relativePolicy), landmarkPublication: b64(inp.publication)} : {})};
  return value;
}

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessRawMtcStatus(input(vector));
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// Section 3.3.3: an MTC stream that names the indirect issuer's new key and carries its proof.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const run = () => resolveStatusHistory({targetDer: d('target-standalone'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    mtcPolicy: structuredClone(inp.standalonePolicy), crlIssuerDer: d('crl-issuer-old'),
    ...(vector.signer ? {crlIssuerSignerDer: d('crl-issuer-new')} : {}),
    ...(vector.signerProof ? {crlIssuerSignerProof: {mtcPolicy: structuredClone(inp[vector.signerProof])}} : {}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:281474976710659',
      scope: 'issuer:mtc-ca-0102', sourceId, kind: 'CRL', crlDistributionPoint: corpus.distributionPoint,
      compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects.ca.sha256, crlIssuerSha256: corpus.objects['crl-issuer-old'].sha256,
      ...(vector.signer && !vector.noSignerHash ? {crlIssuerSignerSha256: corpus.objects['crl-issuer-new'].sha256} : {})},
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
