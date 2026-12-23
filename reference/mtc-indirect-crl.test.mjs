import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-indirect-crl.json');
const vectors = load('raw-mtc-indirect-crl-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const b64 = value => Buffer.from(value, 'base64');
const inp = corpus.inputs;
const sourceId = 'mtc-indirect-crl-source';
const reference = () => ({treeSize: inp.reference.treeSize, rootHash: Buffer.from(inp.reference.rootHashHex, 'hex')});
const signatures = () => inp.checkpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)}));
// The relative target's section 3.5 inputs, and the relative CRL issuer's checkpoint inputs (with its own policy
// and landmark publication for a standalone target).
const relativeTarget = () => ({policy: structuredClone(inp.relativePolicy), landmarkPublication: b64(inp.publication),
  referenceCheckpoint: reference(), checkpointSignatures: signatures(),
  subtreeConsistencyProof: Buffer.from(inp.targetConsistencyHex, 'hex')});
const issuerRelative = own => ({referenceCheckpoint: reference(), checkpointSignatures: signatures(),
  subtreeConsistencyProof: Buffer.from(inp.issuerConsistencyHex, 'hex'),
  ...(own ? {policy: structuredClone(inp.relativePolicy), landmarkPublication: b64(inp.publication)} : {})});

test('MTC indirect CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-mtc08-indirect-crl-der-v1');
  assert.equal(vectors.format, 'original-mtc08-indirect-crl-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(sha(b64(inp.publication)), inp.relativePolicy.landmarkPublicationSha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const input = {kind: 'CRL', recordDer: d(vector.record),
    targetDer: d(vector.target === 'relative' ? 'target-relative' : 'target-standalone'), issuerDer: d('ca'),
    crlIssuerDer: d(vector.crlIssuer), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, crlDistributionPoint: corpus.distributionPoint,
      compromiseMode: 'revocation-time-only', crlIssuerSha256: corpus.objects[vector.crlIssuer].sha256},
    admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: corpus.receiptAt, sourceId},
    ...(vector.target === 'relative' ? {relative: relativeTarget()} : {mtcPolicy: structuredClone(inp.standalonePolicy)})};
  if (vector.crlIssuerProof === 'relative' || vector.crlIssuerProof === 'relative-own')
    input.crlIssuerRelative = issuerRelative(vector.crlIssuerProof === 'relative-own');
  else if (vector.crlIssuerProof) input.crlIssuerMtcPolicy = structuredClone(inp[vector.crlIssuerProof]);
  const result = assessRawMtcStatus(input);
  if (['GOOD', 'REVOKED'].includes(vector.expected)) {
    assert.equal(result.status, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

// Section 3.3.3: an MTC stream names its CRL issuer and supplies that certificate's proof input.
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head];
  const run = () => resolveStatusHistory({targetDer: d('target-relative'), issuerDer: d('ca'), evaluatedAt: h.evaluatedAt,
    relative: relativeTarget(), crlIssuerDer: d('crl-issuer-relative'),
    ...(vector.withoutProof ? {} : {crlIssuerProof: {relative: issuerRelative(false)}}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: 'serial:281474976710656',
      scope: 'issuer:mtc-ca-0102', sourceId, kind: 'CRL', crlDistributionPoint: corpus.distributionPoint,
      compromiseMode: 'revocation-time-only', issuerSha256: corpus.objects.ca.sha256,
      crlIssuerSha256: corpus.objects['crl-issuer-relative'].sha256},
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
