import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';
import {assessMtcSignerIssuance, assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';
import {assessRawMtcTlogNoteRelativeIssuance} from './raw-mtc-tlog-note.mjs';
import {assessRawMtcActiveSubtreeSet} from './raw-mtc-active-subtrees.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mtc-operator-quorum.json');
const vectors = load('raw-mtc-operator-quorum-cases.json');
const issuance = load(corpus.source.issuanceCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const uint = (value, width) => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes.subarray(8 - width);
};
const vector = (bytes, width) => Buffer.concat([uint(bytes.length, width), bytes]);
const root = Buffer.from(corpus.rootHashHex, 'hex');
const relativeCertificate = b64(issuance.certificate.base64);
const publication = b64(issuance.publication.base64);
const cosigner = name => corpus.cosigners.find(c => c.name === name);
const nameOf = c => `oid/1.3.6.1.4.1.${[...Buffer.from(c.idHex, 'hex')].join('.')}`;
const message = (c, timestamp, hash = root) => Buffer.concat([Buffer.from('subtree/v1\n\0'), vector(Buffer.from(nameOf(c)), 1),
  uint(timestamp, 8), vector(Buffer.from(issuance.identities.logOrigin), 1), uint(0, 8), uint(corpus.treeSize, 8), hash]);

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const length = body.length < 0x80 ? Buffer.from([body.length])
    : body.length < 0x100 ? Buffer.from([0x81, body.length]) : Buffer.from([0x82, body.length >> 8, body.length & 0xff]);
  return Buffer.concat([Buffer.from([tag]), length, body]);
};
// The relative certificate with cosignatures in its MTCProof, whose last field is the empty cosignature vector.
function standaloneCertificate(signers) {
  const body = relativeCertificate.subarray(relativeCertificate[1] === 0x81 ? 3 : 2);
  const tbsLength = body[1] === 0x81 ? 3 + body[2] : 2 + body[1];
  const algorithmLength = 2 + body[tbsLength + 1];
  const proof = body.subarray(tbsLength + algorithmLength + 3);
  assert.equal(proof.subarray(-3).toString('hex'), '000000');
  const signatures = Buffer.concat(signers.flatMap(c => [vector(Buffer.from(c.idHex, 'hex'), 1),
    vector(b64(c.subtreeSignatureBase64), 2)]));
  return der(0x30, body.subarray(0, tbsLength + algorithmLength),
    der(0x03, Buffer.from([0]), proof.subarray(0, -3), vector(signatures, 3)));
}
function ldpResponse(signers) {
  const signatures = Buffer.concat(signers.flatMap(c => [vector(Buffer.from(c.idHex, 'hex'), 1),
    vector(b64(c.checkpointSignatureBase64), 2)]));
  const checkpoint = Buffer.concat([uint(corpus.treeSize, 6), root, uint(corpus.timestamp, 8), vector(signatures, 3)]);
  const proof = Buffer.concat([uint(0, 6), uint(1, 6), root, uint(1, 6), root, uint(0, 2)]);
  return Buffer.concat([vector(publication, 3), vector(checkpoint, 3), vector(proof, 2)]);
}
function note(signers, unavailable, item) {
  const lines = signers.map(c => {
    const keyId = createHash('sha256').update(nameOf(c)).update(Buffer.from([0x0a, 0x06]))
      .update(b64(c.publicKeySpkiBase64).subarray(-1312)).digest().subarray(0, 4);
    if (unavailable.includes(c.name)) keyId[0] ^= 1;
    return `\u2014 ${nameOf(c)} ${Buffer.concat([keyId, uint(item.zero === c.name ? 0 : corpus.timestamp, 8), b64(c.checkpointSignatureBase64)]).toString('base64')}`;
  });
  return Buffer.from([issuance.identities.logOrigin, corpus.treeSize, root.toString('base64'), '', ...lines, ''].join('\n'));
}

function policyFor(item) {
  const policy = structuredClone(issuance.policy);
  policy.cosigners = corpus.cosigners.map(({idHex, role, operatorId, publicKeySpkiBase64}) =>
    ({idHex, role, publicKeySpkiBase64, operatorId}));
  policy.requiredRoles = item.requiredRoles ?? ['ca'];
  if (item.threshold !== undefined) policy.independentThreshold = item.threshold;
  if (item.bound !== undefined) policy.failureBound = item.bound;
  const [ca, aMirror, , bMirror] = policy.cosigners;
  if (item.change === 'cosigner-operator-absent') delete bMirror.operatorId;
  if (item.change === 'ca-operator-absent') delete ca.operatorId;
  if (item.change === 'operator-not-visible-ascii') bMirror.operatorId = 'b example';
  if (item.change === 'one-key-two-operators') bMirror.publicKeySpkiBase64 = aMirror.publicKeySpkiBase64;
  const row = name => policy.cosigners.find(c => c.idHex === cosigner(name).idHex);
  for (const [name, other] of Object.entries(item.sameKey ?? {})) row(name).publicKeySpkiBase64 = row(other).publicKeySpkiBase64;
  for (const name of item.noKey ?? []) delete row(name).publicKeySpkiBase64;
  for (const [name, [first, last]] of Object.entries(item.periods ?? {})) {
    if (first !== null) row(name).keyNotBefore = first;
    if (last !== null) row(name).keyNotAfter = last;
  }
  if (item.stateTime !== undefined) policy.keyStateTime = item.stateTime;
  // A second ID of one operator, as after a key rotation. The role is not part of the signed message.
  for (const [name, role] of Object.entries(item.roles ?? {})) row(name).role = role;
  for (const [name, at] of Object.entries(item.compromised ?? {})) row(name).compromisedAt = at;
  // A third operator that signed nothing here.
  if (item.outsider) policy.cosigners.push({idHex: '0107', role: 'witness', operatorId: 'c.example', compromisedAt: item.outsider});
  const signature = name => cosigner(name)[item.path === 'standalone' ? 'subtreeSignatureBase64' : 'checkpointSignatureBase64'];
  const rows = item.rows ?? Object.entries(item.evidence ?? {}).map(([name, at]) => [sha(b64(signature(name))), at]);
  if (rows.length) policy.cosignatureTimeEvidence = rows.map(x => x && {signatureHash: x[0], upperBound: x[1]});
  return policy;
}

const PATHS = {
  standalone(policy, signers) {
    delete policy.landmarkPublicationFormat;
    return assessRawMtcIssuance({certificateDer: standaloneCertificate(signers), policy: {...policy, representation: 'standalone'}});
  },
  direct: (policy, signers, unavailable, item) => assessRawMtcRelativeIssuance({certificateDer: relativeCertificate, policy, landmarkPublication: publication,
    ...(item.noReference ? {} : {referenceCheckpoint: {treeSize: corpus.treeSize, rootHash: root}}), checkpointSignatures: directRows(signers, item),
    subtreeConsistencyProof: Buffer.alloc(0)}),
  ldp: (policy, signers) => assessRawMtcLdpResponse({certificateDer: relativeCertificate, responseBytes: ldpResponse(signers),
    policy: {...policy, ldpEvaluatedAt: corpus.timestamp, ldpMaxAgeSeconds: '0'}}),
  note(policy, signers, unavailable, item) {
    const noteBytes = note(signers, unavailable, item);
    return assessRawMtcTlogNoteRelativeIssuance({certificateDer: relativeCertificate, policy: {...policy, checkpointNoteSha256: sha(noteBytes)},
      landmarkPublication: publication, noteBytes, subtreeConsistencyProof: Buffer.alloc(0)});
  },
  active: (policy, signers) => assessRawMtcActiveSubtreeSet({policy, landmarkPublication: publication, acceptedHeadNumber: 1,
    sourceAdmission: {sourceId: 'landmark-source', caIdHex: policy.caIdHex, logNumber: 1, logOrigin: policy.landmarkLogOrigin,
      publicationSha256: policy.landmarkPublicationSha256, admittedAt: policy.landmarkAdmittedAt, evaluatedAt: policy.landmarkAdmittedAt,
      freshThrough: policy.landmarkAdmittedAt, minimumTrustedTreeSize: '1', maxActiveLandmarksForLog: 1,
      previousLatest: null, previousPublicationSha256: null},
    referenceCheckpoint: {treeSize: corpus.treeSize, rootHash: root}, checkpointSignatures: directRows(signers),
    subtreeProofs: [{landmarkNumber: 1, position: 0, start: 0, end: 1, subtreeHash: root, proof: Buffer.alloc(0)},
      {landmarkNumber: 1, position: 1, start: 1, end: 1, subtreeHash: createHash('sha256').digest(), proof: Buffer.alloc(0)}]}),
};
function directRows(signers, item = {}) {
  return signers.map(c => ({idHex: c.idHex, message: message(c, item.zero === c.name ? 0 : corpus.timestamp,
    item.otherRoot === c.name ? Buffer.alloc(32, 1) : root), signature: b64(c.checkpointSignatureBase64)}));
}

test('the operator corpus holds valid signatures over the retained entry', () => {
  assert.equal(corpus.format, 'original-mtc09-operator-quorum-v1');
  assert.equal(vectors.format, 'original-mtc09-operator-quorum-cases-v1');
  assert.equal(sha(relativeCertificate), corpus.source.certificateSha256);
  assert.equal(sha(publication), corpus.source.publicationSha256);
  for (const c of corpus.cosigners) {
    const key = createPublicKey({key: b64(c.publicKeySpkiBase64), format: 'der', type: 'spki'});
    assert.equal(key.asymmetricKeyType, 'ml-dsa-44');
    assert.equal(verify(null, message(c, corpus.timestamp), key, b64(c.checkpointSignatureBase64)), true, c.name);
    assert.equal(verify(null, message(c, 0), key, b64(c.subtreeSignatureBase64)), true, c.name);
  }
});

for (const item of vectors.cases) test(item.id, () => {
  const unavailable = item.unavailable ?? [];
  const cut = value => b64(value).subarray(0, -1).toString('base64');
  const signers = item.signers.map(cosigner).map(c => item.cut !== c.name ? c : {...c,
    checkpointSignatureBase64: cut(c.checkpointSignatureBase64), subtreeSignatureBase64: cut(c.subtreeSignatureBase64)});
  let result;
  // The standalone entry reports a policy error by throwing.
  try { result = PATHS[item.path](policyFor(item), signers, unavailable, item); }
  catch (error) {
    if (!error.code) throw error;
    result = {decision: 'REJECTED', reason: error.code};
  }
  assert.equal(result.reason ?? result.decision, item.expected);
  if (result.reason) {
    assert.equal(result.decision, /_KEY_UNAVAILABLE$|_FAILURE_BOUND$/.test(item.expected) ? 'INDETERMINATE' : 'REJECTED');
    return;
  }
  const verified = signers.filter(c => !unavailable.includes(c.name) && !item.noKey?.includes(c.name));
  assert.deepEqual(result.independentOperators, item.threshold === undefined ? undefined
    : [...new Set(verified.map(c => c.operatorId))].filter(o => o !== 'ca.example').sort());
  assert.deepEqual(result.cosignatures.map(c => c.cosignerIdHex), verified.map(c => c.idHex));
  if (result.claimedTimestamps) assert.deepEqual(result.claimedTimestamps.map(c => c.idHex), verified.map(c => c.idHex));
  assert.equal(result.keyStateTime, item.stateTime);
  assert.deepEqual(result.failedOperators, item.compromised || item.outsider ? item.failed : undefined);
});

test('a relative signer reports the operators that were counted', () => {
  const signers = ['ca', 'a-mirror', 'b-mirror'].map(cosigner);
  const relative = {policy: policyFor({threshold: 2, bound: 1}), landmarkPublication: publication,
    referenceCheckpoint: {treeSize: corpus.treeSize, rootHash: root}, checkpointSignatures: directRows(signers),
    subtreeConsistencyProof: Buffer.alloc(0)};
  const {proven, details} = assessMtcSignerIssuance({certificateDer: relativeCertificate, relative});
  assert.equal(proven, true);
  assert.deepEqual(details.relativeIssuance.independentOperators, ['a.example', 'b.example']);
});

// The status entry copies each policy it is given. A copy without these fields would lower the threshold without a sign,
// so every policy input is run with a threshold its cosignatures meet and with one they do not.
const indirect = load('raw-mtc-indirect-crl.json');
const delegated = load('raw-ldp-delegated-status.json');
const responder = load(delegated.statusCorpus);
const withOperators = (policy, threshold) => {
  const copy = structuredClone(policy);
  copy.cosigners.forEach(c => { c.operatorId = c.role === 'ca' ? 'ca.example' : 'a.example'; });
  // Admitted, but it signed nothing here.
  copy.cosigners.push({idHex: '0105', role: 'witness', publicKeySpkiBase64: cosigner('b-mirror').publicKeySpkiBase64, operatorId: 'b.example'});
  return threshold === undefined ? copy : {...copy, independentThreshold: threshold, failureBound: threshold - 1};
};
const status = (source, record, kind, target, extra) => {
  const object = id => b64(source.objects[id].derBase64), sourceId = 'status-source';
  const {policy, ...rest} = extra;
  return assessRawMtcStatus({kind, recordDer: object(record), targetDer: object(target), issuerDer: object('ca'),
    policy: {issuerSha256: source.objects.ca.sha256, sourceId, ...policy},
    admittedReceipt: {recordSha256: source.objects[record].sha256, observedAt: rest.knownAt, sourceId}, ...rest});
};
const crlRelative = (consistencyHex, policy) => ({
  ...(policy ? {policy, landmarkPublication: b64(indirect.inputs.publication)} : {}),
  referenceCheckpoint: {treeSize: indirect.inputs.reference.treeSize, rootHash: Buffer.from(indirect.inputs.reference.rootHashHex, 'hex')},
  checkpointSignatures: indirect.inputs.checkpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)})),
  subtreeConsistencyProof: Buffer.from(consistencyHex, 'hex')});
const crlVectors = load('raw-mtc-indirect-crl-cases.json').cases;
const crl = (target, issuerForm, targetThreshold, issuerThreshold) => {
  const item = crlVectors.find(x => x.id === `mtc-indirect-crl-${target}-target-${issuerForm}-issuer`);
  return status(indirect, item.record, 'CRL', target === 'relative' ? 'target-relative' : 'target-standalone', {
    stateAt: indirect.stateAt, knownAt: indirect.knownAt, crlIssuerDer: b64(indirect.objects[item.crlIssuer].derBase64),
    policy: {crlDistributionPoint: indirect.distributionPoint, compromiseMode: 'revocation-time-only',
      crlIssuerSha256: indirect.objects[item.crlIssuer].sha256},
    ...(target === 'relative' ? {relative: crlRelative(indirect.inputs.targetConsistencyHex, withOperators(indirect.inputs.relativePolicy, targetThreshold))}
      : {mtcPolicy: withOperators(indirect.inputs.standalonePolicy, targetThreshold)}),
    ...(issuerForm === 'relative' ? {crlIssuerRelative: crlRelative(indirect.inputs.issuerConsistencyHex, withOperators(indirect.inputs.relativePolicy, issuerThreshold))}
      : {crlIssuerMtcPolicy: withOperators(indirect.inputs.standalonePolicy, issuerThreshold)})});
};
const ocsp = (form, targetThreshold, responderThreshold) => {
  const inputs = responder.inputs;
  const record = `ocsp-relative-target-by-${form}-responder`;
  return status(responder, record, 'OCSP', delegated.targetId, {stateAt: 1780360200, knownAt: 1780444800,
    responderDer: b64(responder.objects[`responder-${form}`].derBase64), policy: {compromiseMode: 'use-invalidity-date'},
    relative: {policy: withOperators(delegated.policy, targetThreshold), ldpResponseBytes: b64(delegated.responses.valid.base64)},
    ...(form === 'standalone' ? {responderMtcPolicy: withOperators(inputs.standalonePolicy, responderThreshold)} : {responderRelative: {
      policy: withOperators(inputs.relativePolicy, responderThreshold), landmarkPublication: b64(inputs.publication),
      referenceCheckpoint: {treeSize: responder.reference.treeSize, rootHash: Buffer.from(responder.reference.rootHashHex, 'hex')},
      checkpointSignatures: inputs.responderCheckpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)})),
      subtreeConsistencyProof: Buffer.from(inputs.responderConsistencyHex, 'hex')}})});
};
const reason = result => result.status ?? result.reasons[0];
const STATUS = {
  'a standalone target policy': [t => crl('standalone', 'standalone', t), 'MTC_COSIGNER_QUORUM'],
  'a relative target policy': [t => crl('relative', 'standalone', t), 'MTC_CHECKPOINT_QUORUM'],
  'an LDP target policy': [t => ocsp('standalone', t), 'MTC_CHECKPOINT_QUORUM'],
  'a standalone CRL issuer policy': [t => crl('standalone', 'standalone', undefined, t), 'MTC_COSIGNER_QUORUM'],
  'a relative CRL issuer policy': [t => crl('standalone', 'relative', undefined, t), 'MTC_CHECKPOINT_QUORUM'],
  'a standalone responder policy': [t => ocsp('standalone', undefined, t), 'MTC_COSIGNER_QUORUM'],
};
for (const [name, [run, expected]] of Object.entries(STATUS)) test(`${name} keeps its operator threshold in the status entry`, () => {
  const plain = reason(run());
  assert.match(plain, /^(?:GOOD|REVOKED)$/);
  assert.equal(reason(run(1)), plain);
  assert.equal(reason(run(2)), expected);
});

test('policies that differ in operators or threshold are not one policy', () => {
  assert.equal(reason(ocsp('relative', 1, 1)), 'GOOD');
  assert.equal(reason(ocsp('relative', 1)), 'MTC_POLICY');
  const run = change => {
    const inputs = structuredClone(delegated.policy);
    const target = withOperators(inputs), delegate = withOperators(responder.inputs.standalonePolicy);
    change(delegate.cosigners);
    return reason(status(responder, 'ocsp-relative-target-by-standalone-responder', 'OCSP', delegated.targetId, {stateAt: 1780360200, knownAt: 1780444800,
      responderDer: b64(responder.objects['responder-standalone'].derBase64), policy: {compromiseMode: 'use-invalidity-date'},
      relative: {policy: target, ldpResponseBytes: b64(delegated.responses.valid.base64)}, responderMtcPolicy: delegate}));
  };
  assert.equal(run(() => {}), 'GOOD');
  assert.equal(run(cosigners => { cosigners[1].operatorId = 'c.example'; }), 'MTC_POLICY');
});

// Unavailable cosigner keys in the status entry. Both policies of one call admit the same cosigners, so the key that is
// not available is needed only by the policy under test.
const keyPolicy = (policy, stateAt, form, needed) => {
  const copy = structuredClone(policy);
  copy.requiredRoles = needed ? ['ca', 'mirror'] : ['ca'];
  const mirror = copy.cosigners.find(c => c.role === 'mirror');
  if (form === 'absent') delete mirror.publicKeySpkiBase64;
  else {
    Object.assign(mirror, {keyNotBefore: '0', keyNotAfter: String(form === 'ended' ? stateAt - 1 : stateAt)});
    copy.keyStateTime = String(form === 'other-time' ? stateAt - 1 : stateAt);
  }
  return copy;
};
// The state time of the delegate's policy alone can differ too.
const formOf = (form, name) => form !== 'other-delegate-time' ? form : name === 'delegate' ? 'other-time' : 'current';
const altered = (source, id) => {
  const bytes = b64(source.objects[id].derBase64);
  bytes[bytes.length - 1] ^= 1;
  return bytes;
};
const crlKeys = (target, issuerForm, role) => (form, change) => {
  const item = crlVectors.find(x => x.id === `mtc-indirect-crl-${target}-target-${issuerForm}-issuer`);
  const {standalonePolicy, relativePolicy, targetConsistencyHex, issuerConsistencyHex} = indirect.inputs;
  const policy = (base, name) => keyPolicy(base, indirect.stateAt, formOf(form, name), role === name);
  const recordDer = change ? altered(indirect, item.record) : b64(indirect.objects[item.record].derBase64);
  return assessRawMtcStatus({kind: 'CRL', recordDer, issuerDer: b64(indirect.objects.ca.derBase64),
    targetDer: b64(indirect.objects[target === 'relative' ? 'target-relative' : 'target-standalone'].derBase64),
    stateAt: indirect.stateAt, knownAt: indirect.knownAt, crlIssuerDer: b64(indirect.objects[item.crlIssuer].derBase64),
    policy: {issuerSha256: indirect.objects.ca.sha256, sourceId: 'status-source', crlDistributionPoint: indirect.distributionPoint,
      compromiseMode: 'revocation-time-only', crlIssuerSha256: indirect.objects[item.crlIssuer].sha256},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: indirect.knownAt, sourceId: 'status-source'},
    ...(target === 'relative' ? {relative: crlRelative(targetConsistencyHex, policy(relativePolicy, 'target'))} : {mtcPolicy: policy(standalonePolicy, 'target')}),
    ...(issuerForm === 'relative' ? {crlIssuerRelative: crlRelative(issuerConsistencyHex, policy(relativePolicy, 'delegate'))}
      : {crlIssuerMtcPolicy: policy(standalonePolicy, 'delegate')})});
};
const ocspKeys = role => (form, change) => {
  const stateAt = 1780360200, record = 'ocsp-relative-target-by-standalone-responder';
  const recordDer = change ? altered(responder, record) : b64(responder.objects[record].derBase64);
  return assessRawMtcStatus({kind: 'OCSP', recordDer, targetDer: b64(responder.objects[delegated.targetId].derBase64),
    issuerDer: b64(responder.objects.ca.derBase64), stateAt, knownAt: 1780444800,
    responderDer: b64(responder.objects['responder-standalone'].derBase64),
    policy: {issuerSha256: responder.objects.ca.sha256, sourceId: 'status-source', compromiseMode: 'use-invalidity-date'},
    admittedReceipt: {recordSha256: sha(recordDer), observedAt: 1780444800, sourceId: 'status-source'},
    relative: {policy: keyPolicy(delegated.policy, stateAt, formOf(form, 'target'), role === 'target'), ldpResponseBytes: b64(delegated.responses.valid.base64)},
    responderMtcPolicy: keyPolicy(responder.inputs.standalonePolicy, stateAt, formOf(form, 'delegate'), role === 'delegate')});
};
const KEYS = {
  'a standalone target policy': [crlKeys('standalone', 'standalone', 'target'), 'MTC_COSIGNER_KEY_UNAVAILABLE', 'TARGET'],
  'a relative target policy': [crlKeys('relative', 'standalone', 'target'), 'MTC_CHECKPOINT_KEY_UNAVAILABLE', 'TARGET'],
  'an LDP target policy': [ocspKeys('target'), 'MTC_CHECKPOINT_KEY_UNAVAILABLE', 'TARGET'],
  'a standalone CRL issuer policy': [crlKeys('standalone', 'standalone', 'delegate'), 'MTC_COSIGNER_KEY_UNAVAILABLE', 'DELEGATE'],
  'a relative CRL issuer policy': [crlKeys('standalone', 'relative', 'delegate'), 'MTC_CHECKPOINT_KEY_UNAVAILABLE', 'DELEGATE'],
  'a standalone responder policy': [ocspKeys('delegate'), 'MTC_COSIGNER_KEY_UNAVAILABLE', 'DELEGATE'],
};
for (const [name, [run, code, whose]] of Object.entries(KEYS)) test(`${name} keeps its cosigner key state in the status entry`, () => {
  assert.match(run('current').decision, /^(?:GOOD|REVOKED)$/);
  for (const form of ['absent', 'ended']) {
    const result = run(form);
    assert.equal(result.decision, 'INDETERMINATE');
    assert.equal(result.reasons[0], code);
    assert.equal(result.issuanceOpenFor, whose);
    // The record is still read, so its own failure comes first.
    assert.equal(run(form, true).decision, 'REJECTED');
    assert.match(run(form, true).reasons[0], /_SIGNATURE_INVALID$/);
  }
  for (const form of ['other-time', 'other-delegate-time']) assert.equal(run(form).reasons[0], 'MTC_POLICY', form);
});

test('policies that differ in key periods or key state time are not one policy', () => {
  const run = (change, relativeResponder) => {
    const stateAt = 1780360200, inputs = responder.inputs, form = relativeResponder ? 'relative' : 'standalone';
    const target = keyPolicy(delegated.policy, stateAt, 'current', true);
    const delegate = keyPolicy(relativeResponder ? inputs.relativePolicy : inputs.standalonePolicy, stateAt, 'current', true);
    change(target, delegate);
    return reason(status(responder, `ocsp-relative-target-by-${form}-responder`, 'OCSP', delegated.targetId, {stateAt, knownAt: 1780444800,
      responderDer: b64(responder.objects[`responder-${form}`].derBase64), policy: {compromiseMode: 'use-invalidity-date'},
      relative: {policy: target, ldpResponseBytes: b64(delegated.responses.valid.base64)},
      ...(relativeResponder ? {responderRelative: {policy: delegate, landmarkPublication: b64(inputs.publication),
        referenceCheckpoint: {treeSize: responder.reference.treeSize, rootHash: Buffer.from(responder.reference.rootHashHex, 'hex')},
        checkpointSignatures: inputs.responderCheckpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)})),
        subtreeConsistencyProof: Buffer.from(inputs.responderConsistencyHex, 'hex')}} : {responderMtcPolicy: delegate})}));
  };
  for (const form of [false, true]) {
    assert.equal(run(() => {}, form), 'GOOD');
    assert.equal(run((target, delegate) => { delegate.cosigners[1].keyNotBefore = '1'; }, form), 'MTC_POLICY');
    assert.equal(run((target, delegate) => { delegate.cosigners[1].keyNotAfter = '9999999999'; }, form), 'MTC_POLICY');
  }
  const noPeriods = (target, delegate) => [target, delegate].forEach(p => p.cosigners.forEach(c => { delete c.keyNotBefore; delete c.keyNotAfter; }));
  assert.equal(run(noPeriods, true), 'GOOD');
  assert.equal(run((target, delegate) => { noPeriods(target, delegate); delete delegate.keyStateTime; }, true), 'MTC_POLICY');
});

test('an LDP target and its relative responder with one threshold and two failure bounds are not one policy', () => {
  // Two operators are needed. The second one has no key, so both proofs stay open and the comparison is reached.
  const extra = '0105', unverifiable = Buffer.alloc(2420), inputs = responder.inputs;
  const response = b64(delegated.responses.valid.base64);
  const landmarks = response.subarray(0, 3 + response.readUIntBE(0, 3));
  const checkpoint = response.subarray(landmarks.length + 3, landmarks.length + 3 + response.readUIntBE(landmarks.length, 3));
  const rows = Buffer.concat([checkpoint.subarray(49), vector(Buffer.from(extra, 'hex'), 1), vector(unverifiable, 2)]);
  const ldpResponseBytes = Buffer.concat([landmarks, vector(Buffer.concat([checkpoint.subarray(0, 46), vector(rows, 3)]), 3),
    response.subarray(landmarks.length + 3 + checkpoint.length)]);
  const run = (targetBound, responderBound) => {
    const policy = (base, failureBound) => {
      const copy = structuredClone(base);
      copy.cosigners.forEach(c => { c.operatorId = `${c.role}.example`; });
      copy.cosigners.push({idHex: extra, role: 'witness', operatorId: 'b.example'});
      return {...copy, independentThreshold: 2, failureBound};
    };
    const checkpoints = inputs.responderCheckpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)}));
    const last = Buffer.from(checkpoints[1].message), name = Buffer.from('oid/1.3.6.1.4.1.1.3');
    last[last.indexOf(name) + name.length - 1] = 0x35;
    return status(responder, 'ocsp-relative-target-by-relative-responder', 'OCSP', delegated.targetId, {stateAt: 1780360200, knownAt: 1780444800,
      responderDer: b64(responder.objects['responder-relative'].derBase64), policy: {compromiseMode: 'use-invalidity-date'},
      relative: {policy: policy(delegated.policy, targetBound), ldpResponseBytes},
      responderRelative: {policy: policy(inputs.relativePolicy, responderBound), landmarkPublication: b64(inputs.publication),
        referenceCheckpoint: {treeSize: responder.reference.treeSize, rootHash: Buffer.from(responder.reference.rootHashHex, 'hex')},
        checkpointSignatures: [...checkpoints, {idHex: extra, message: last, signature: unverifiable}],
        subtreeConsistencyProof: Buffer.from(inputs.responderConsistencyHex, 'hex')}}).reasons[0];
  };
  for (const bound of [0, 1]) assert.equal(run(bound, bound), 'MTC_CHECKPOINT_KEY_UNAVAILABLE');
  assert.equal(run(1, 0), 'MTC_POLICY');
});

// Later compromise in the status entry. Both policies name one compromised operator, and evidence covers only the
// cosignature that the policy under test needs.
const compromisePolicy = (policy, hash) => {
  const copy = withOperators(policy, 1);
  copy.cosigners.find(c => c.role === 'mirror' && c.operatorId === 'a.example').compromisedAt = '1000';
  return {...copy, ...(hash ? {cosignatureTimeEvidence: [{signatureHash: hash, upperBound: '999'}]} : {})};
};
const mirrorSignature = rows => sha(b64(rows.find(x => x.idHex === '0103').signature));
// The cosignature of 0103 in a certificate or a response: its ID, then the length and the signature.
const embeddedSignature = (bytes, algorithm) => {
  const length = {'ed25519': 64, 'ml-dsa-44': 2420}[algorithm], head = Buffer.concat([Buffer.from([2, 1, 3]), uint(length, 2)]);
  const at = bytes.indexOf(head);
  assert.ok(at > 0 && bytes.indexOf(head, at + 1) < 0);
  return sha(bytes.subarray(at + head.length, at + head.length + length));
};
const algorithmOf = policy => createPublicKey({key: b64(policy.cosigners.find(c => c.idHex === '0103').publicKeySpkiBase64),
  format: 'der', type: 'spki'}).asymmetricKeyType;
const compromised = {
  crl: (target, issuerForm) => ({covered, policies = x => x}) => {
    const item = crlVectors.find(x => x.id === `mtc-indirect-crl-${target}-target-${issuerForm}-issuer`), inputs = indirect.inputs;
    const targetId = target === 'relative' ? 'target-relative' : 'target-standalone';
    const make = (form, id, name) => {
      const policy = form === 'relative' ? inputs.relativePolicy : inputs.standalonePolicy;
      const hash = form === 'relative' ? mirrorSignature(inputs.checkpoints)
        : embeddedSignature(b64(indirect.objects[id].derBase64), algorithmOf(policy));
      return policies(compromisePolicy(policy, covered.includes(name) && hash), name);
    };
    const one = make(target, targetId, 'target'), other = make(issuerForm, item.crlIssuer, 'delegate');
    return status(indirect, item.record, 'CRL', targetId, {stateAt: indirect.stateAt, knownAt: indirect.knownAt,
      crlIssuerDer: b64(indirect.objects[item.crlIssuer].derBase64), policy: {crlDistributionPoint: indirect.distributionPoint,
        compromiseMode: 'revocation-time-only', crlIssuerSha256: indirect.objects[item.crlIssuer].sha256},
      ...(target === 'relative' ? {relative: crlRelative(inputs.targetConsistencyHex, one)} : {mtcPolicy: one}),
      ...(issuerForm === 'relative' ? {crlIssuerRelative: crlRelative(inputs.issuerConsistencyHex, other)} : {crlIssuerMtcPolicy: other})});
  },
  ocsp: form => ({covered, policies = x => x}) => {
    const inputs = responder.inputs, response = b64(delegated.responses.valid.base64), relative = form === 'relative';
    const delegateDer = b64(responder.objects[`responder-${form}`].derBase64);
    const base = relative ? inputs.relativePolicy : inputs.standalonePolicy;
    const target = policies(compromisePolicy(delegated.policy, covered.includes('target') && embeddedSignature(response, algorithmOf(delegated.policy))), 'target');
    const delegate = policies(compromisePolicy(base, covered.includes('delegate') &&
      (relative ? mirrorSignature(inputs.responderCheckpoints) : embeddedSignature(delegateDer, algorithmOf(base)))), 'delegate');
    return status(responder, `ocsp-relative-target-by-${form}-responder`, 'OCSP', delegated.targetId, {stateAt: 1780360200, knownAt: 1780444800,
      responderDer: delegateDer, policy: {compromiseMode: 'use-invalidity-date'}, relative: {policy: target, ldpResponseBytes: response},
      ...(relative ? {responderRelative: {policy: delegate, landmarkPublication: b64(inputs.publication),
        referenceCheckpoint: {treeSize: responder.reference.treeSize, rootHash: Buffer.from(responder.reference.rootHashHex, 'hex')},
        checkpointSignatures: inputs.responderCheckpoints.map(x => ({idHex: x.idHex, message: b64(x.message), signature: b64(x.signature)})),
        subtreeConsistencyProof: Buffer.from(inputs.responderConsistencyHex, 'hex')}} : {responderMtcPolicy: delegate})});
  },
};
for (const [name, run] of Object.entries({
  'a standalone target and CRL issuer': compromised.crl('standalone', 'standalone'),
  'a standalone target and a relative CRL issuer': compromised.crl('standalone', 'relative'),
  'a relative target and a standalone CRL issuer': compromised.crl('relative', 'standalone'),
  'an LDP target and a standalone responder': compromised.ocsp('standalone'),
  'an LDP target and a relative responder': compromised.ocsp('relative')})) test(`${name} each need their own time evidence in the status entry`, () => {
  const both = ['target', 'delegate'];
  assert.match(run({covered: both}).decision, /^(?:GOOD|REVOKED)$/);
  for (const [covered, open] of [[['target'], 'DELEGATE'], [['delegate'], 'TARGET']]) {
    const result = run({covered});
    assert.equal(result.decision, 'INDETERMINATE');
    assert.equal(result.reasons[0], 'MTC_OPERATOR_FAILURE_BOUND');
    assert.equal(result.issuanceOpenFor, open);
  }
  // The compromise time is part of the CA's description.
  assert.equal(run({covered: both, policies: (policy, role) => {
    if (role === 'delegate') policy.cosigners.find(c => c.compromisedAt).compromisedAt = '1001';
    return policy;
  }}).reasons[0], 'MTC_POLICY');
});

test('a relative target and its relative CRL issuer may state different time evidence and nothing else', () => {
  const inputs = indirect.inputs, item = crlVectors.find(x => x.id === 'mtc-indirect-crl-relative-target-relative-issuer');
  const run = (targetHash, issuerHash, change = () => {}) => {
    const one = compromisePolicy(inputs.relativePolicy, targetHash), other = compromisePolicy(inputs.relativePolicy, issuerHash);
    change(other);
    return status(indirect, item.record, 'CRL', 'target-relative', {stateAt: indirect.stateAt, knownAt: indirect.knownAt,
      crlIssuerDer: b64(indirect.objects[item.crlIssuer].derBase64), policy: {crlDistributionPoint: indirect.distributionPoint,
        compromiseMode: 'revocation-time-only', crlIssuerSha256: indirect.objects[item.crlIssuer].sha256},
      relative: crlRelative(inputs.targetConsistencyHex, one), crlIssuerRelative: crlRelative(inputs.issuerConsistencyHex, other)});
  };
  const hash = mirrorSignature(inputs.checkpoints), unused = '00'.repeat(32);
  assert.match(run(hash, hash).decision, /^(?:GOOD|REVOKED)$/);
  assert.equal(run(hash, unused).issuanceOpenFor, 'DELEGATE');
  assert.equal(run(unused, hash).issuanceOpenFor, 'TARGET');
  assert.equal(run(hash, hash, policy => { policy.minimumTrustedTreeSize = '2'; }).reasons[0], 'MTC_POLICY');
});
