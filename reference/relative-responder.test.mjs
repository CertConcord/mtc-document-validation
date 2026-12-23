import test from 'node:test';
import assert from 'node:assert/strict';
import {X509Certificate, createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {resolveStatusHistory} from './status-resolution.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-relative-responder.json');
const vectors = load('raw-relative-responder-cases.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const d = id => Buffer.from(corpus.objects[id].derBase64, 'base64');
const b64 = value => Buffer.from(value, 'base64');
const {inputs} = corpus;
const publication = b64(inputs.publication);
const reference = () => ({treeSize: corpus.reference.treeSize, rootHash: Buffer.from(corpus.reference.rootHashHex, 'hex')});
const checkpointSignatures = name => inputs[name].map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)}));
// The target's section 3.5 inputs, and a relative responder's checkpoint inputs (its own policy and
// landmark publication only for a standalone target).
const relativeTarget = () => ({policy: structuredClone(inputs.relativePolicy), landmarkPublication: publication,
  referenceCheckpoint: reference(), checkpointSignatures: checkpointSignatures('targetCheckpoints'),
  subtreeConsistencyProof: Buffer.from(inputs.targetConsistencyHex, 'hex')});
const responderRelative = (name, own = false) => ({referenceCheckpoint: reference(), checkpointSignatures: checkpointSignatures(name),
  subtreeConsistencyProof: Buffer.from(inputs.responderConsistencyHex, 'hex'),
  ...(own ? {policy: structuredClone(inputs.relativePolicy), landmarkPublication: publication} : {})});
const sourceId = 'independent-status-archive';

test('relative responder corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-mtc08-relative-responder-der-v1');
  assert.equal(vectors.format, 'original-mtc08-relative-responder-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(sha(publication), inputs.relativePolicy.landmarkPublicationSha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const issuer = vector.issuer ?? 'ca';
  const input = {kind: 'OCSP', recordDer: d(vector.record),
    targetDer: d(vector.target === 'relative' ? 'target-relative' : 'target-standalone'), issuerDer: d(issuer),
    stateAt: 1780360200, knownAt: 1780444800,
    policy: {issuerSha256: corpus.objects[issuer].sha256, sourceId, compromiseMode: 'use-invalidity-date'},
    admittedReceipt: {recordSha256: corpus.objects[vector.record].sha256, observedAt: 1780362000, sourceId},
    ...(vector.target === 'relative' ? {relative: relativeTarget()} : {mtcPolicy: structuredClone(inputs.standalonePolicy)})};
  if (vector.responder) input.responderDer = d(vector.responder);
  if (vector.responderMtcPolicy) input.responderMtcPolicy = structuredClone(inputs[vector.responderMtcPolicy]);
  if (vector.responderRelative) {
    input.responderRelative = responderRelative(vector.responderRelative, vector.responderRelativeOwn === true);
    // responderRoot: the reference checkpoint root of a second tree that holds this responder.
    if (vector.responderRoot)
      input.responderRelative.referenceCheckpoint = {treeSize: 2, rootHash: Buffer.from(inputs[vector.responderRoot], 'hex')};
    if (vector.responderPublication) input.responderRelative.landmarkPublication = b64(inputs[vector.responderPublication]);
  }
  if (vector.mtcRevision !== undefined) {
    if (input.relative) input.relative.policy.mtcRevision = vector.mtcRevision;
    else input.mtcPolicy.mtcRevision = vector.mtcRevision;
    if (input.responderRelative?.policy) input.responderRelative.policy.mtcRevision = vector.mtcRevision;
  }
  if (vector.targetFormat !== undefined)
    (input.relative?.policy ?? input.mtcPolicy).landmarkPublicationFormat = vector.targetFormat;
  if (vector.responderFormat !== undefined && input.responderRelative?.policy)
    input.responderRelative.policy.landmarkPublicationFormat = vector.responderFormat;
  if (vector.responderFormat !== undefined && input.responderRelative && !input.responderRelative.policy)
    input.responderRelative.policy = {...structuredClone(inputs.relativePolicy),
      mtcRevision: vector.mtcRevision ?? '08', landmarkPublicationFormat: vector.responderFormat};
  const result = assessRawMtcStatus(input);
  if (vector.expected === 'GOOD') {
    assert.equal(result.status, 'GOOD');
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});

test('a responder that holds a cosigner key outside its validity period is refused', () => {
  const run = notAfter => {
    const record = 'ocsp-relative-target-by-cosigner-key-responder', stateAt = 1780360200, relative = relativeTarget();
    const held = new X509Certificate(d('responder-relative-cosigner-key')).publicKey.export({format: 'der', type: 'spki'}).toString('base64');
    const cosigner = relative.policy.cosigners.find(c => c.publicKeySpkiBase64 === held);
    assert.equal(cosigner.role, 'mirror');
    Object.assign(cosigner, {keyNotBefore: '0', keyNotAfter: String(notAfter)});
    Object.assign(relative.policy, {keyStateTime: String(stateAt), requiredRoles: ['ca']});
    return assessRawMtcStatus({kind: 'OCSP', recordDer: d(record), targetDer: d('target-relative'), issuerDer: d('ca'), stateAt,
      knownAt: 1780444800, policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'use-invalidity-date'},
      admittedReceipt: {recordSha256: corpus.objects[record].sha256, observedAt: 1780362000, sourceId}, relative,
      responderDer: d('responder-relative-cosigner-key'), responderRelative: {...responderRelative('cosignerCheckpoints'),
        referenceCheckpoint: {treeSize: 2, rootHash: Buffer.from(inputs.cosignerRootHex, 'hex')}}}).reasons[0];
  };
  for (const notAfter of [1780360200, 1780360199]) assert.equal(run(notAfter), 'MTC_STATUS_RESPONDER_COSIGNER_KEY');
});

// Section 3.3.3: a stream lists its responder proofs by certificate SHA-256 (none: no list); target 'standalone'
// uses the standalone target, whose own policy otherwise proves a standalone responder.
const proofOf = id => id === 'responder-relative'
  ? {certificateSha256: corpus.objects[id].sha256, relative: responderRelative('responderCheckpoints')}
  : {certificateSha256: corpus.objects[id].sha256, mtcPolicy: structuredClone(inputs.standalonePolicy)};
for (const vector of vectors.historyCases) test(vector.id, () => {
  const h = corpus.history, item = h.heads[vector.head], issuer = vector.issuer ?? 'ca';
  const standalone = vector.target === 'standalone';
  const run = () => resolveStatusHistory({targetDer: d(standalone ? 'target-standalone' : 'target-relative'), issuerDer: d(issuer),
    evaluatedAt: h.evaluatedAt, ...(standalone ? {mtcPolicy: structuredClone(inputs.standalonePolicy)} : {relative: relativeTarget()}),
    ...(vector.proofs ? {responderProofs: vector.proofs.map(proofOf)} : {}),
    statusPolicy: {profileId: 'documents:v1', role: 'certificate-status', subjectId: standalone ? 'serial:281474976710659' : 'serial:281474976710656',
      scope: 'issuer:mtc-ca-0102', sourceId: 'relative-ocsp', kind: 'OCSP', compromiseMode: 'use-invalidity-date',
      issuerSha256: corpus.objects[issuer].sha256},
    publicationPolicy: h.publicationPolicy, premises: {sourceRoster: ['relative-ocsp'], rosterComplete: true, noBypass: true,
      publicationDeadlineSeconds: 60, headObservedAt: h.headObservedAt},
    resolutionHead: {entries: item.entryIds.map(d), anchor: item.anchor, proof: Buffer.from(item.proofHex, 'hex'),
      head: {raw: b64(item.head.rawBase64), signature: b64(item.head.signatureBase64)},
      monitor: {raw: b64(item.monitor.rawBase64), signature: b64(item.monitor.signatureBase64)}}});
  if (vector.expected !== 'HISTORY_FACTS_RESOLVED') return assert.throws(run, {code: vector.expected});
  const result = run();
  assert.equal(result.decision, 'HISTORY_FACTS_RESOLVED');
  assert.ok(result.facts.some(f => f.decision === 'ALLOW'));
});
