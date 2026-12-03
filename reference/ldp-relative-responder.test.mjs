import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';
import {assessRawMtcRelativeIssuance} from './raw-mtc-relative.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const cases = load('raw-ldp-relative-responder-cases.json');
const ldp = load(cases.ldpCorpus);
const source = load(cases.statusCorpus);
const {inputs, objects} = source;
const b64 = value => Buffer.from(value, 'base64');
const sha = value => createHash('sha256').update(value).digest('hex');
const der = name => b64(objects[name].derBase64);
const checkpointSignatures = name => inputs[name].map(item => ({idHex: item.idHex,
  message: b64(item.message), signature: b64(item.signature)}));
const sourceId = 'independent-status-archive';

function responderProof() {
  return {policy: structuredClone(inputs.relativePolicy),
    landmarkPublication: b64(inputs.publication),
    referenceCheckpoint: {treeSize: source.reference.treeSize,
      rootHash: Buffer.from(source.reference.rootHashHex, 'hex')},
    checkpointSignatures: checkpointSignatures('responderCheckpoints'),
    subtreeConsistencyProof: Buffer.from(inputs.responderConsistencyHex, 'hex')};
}

test('target LDP and distinct relative responder have separate original proofs', () => {
  assert.equal(cases.format, 'original-ldp-relative-responder-cases-v1');
  assert.equal(sha(der('responder-relative')),
    '34449ea60f4b367dd9fcd0a9a14c4ab1a45adc7a91f8761895c836cc7fa193e8');
  assert.equal(sha(der('ocsp-relative-target-by-relative-responder')),
    '5d7c685cdd3c920f8d47b0b4958ddbe1990b47247e4d1226cce383a913d2b367');
  assert.equal(sha(b64(ldp.responses.valid.base64)), ldp.responses.valid.sha256);
  assert.equal(inputs.responderConsistencyHex.length / 2, 32);
  assert.notEqual(objects['responder-relative'].sha256, objects['target-relative'].sha256);
  const target = assessRawMtcLdpResponse({certificateDer: der('target-relative'),
    responseBytes: b64(ldp.responses.valid.base64), policy: structuredClone(ldp.policy)});
  const responder = assessRawMtcRelativeIssuance({certificateDer: der('responder-relative'),
    ...responderProof()});
  assert.equal(target.decision, 'LDP_RELATIVE_ISSUANCE_BOUND');
  assert.equal(responder.decision, 'RELATIVE_ISSUANCE_BOUND');
  assert.equal(target.checkpointTreeSize, 2);
  assert.equal(responder.referenceTreeSize, 2);
  assert.deepEqual(new Set(responder.admittedRoles), new Set(['ca', 'mirror']));
});

function statusInput() {
  return {kind: 'OCSP',
    recordDer: der('ocsp-relative-target-by-relative-responder'),
    targetDer: der('target-relative'), issuerDer: der('ca'),
    responderDer: der('responder-relative'), responderRelative: responderProof(),
    stateAt: 1780360200, knownAt: 1780444800,
    policy: {issuerSha256: objects.ca.sha256, sourceId,
      compromiseMode: 'use-invalidity-date'},
    admittedReceipt: {recordSha256: objects['ocsp-relative-target-by-relative-responder'].sha256,
      observedAt: 1780362000, sourceId},
    relative: {policy: structuredClone(ldp.policy),
      ldpResponseBytes: b64(ldp.responses.valid.base64)}};
}

for (const vector of cases.cases) test(vector.id, () => {
  const input = statusInput();
  const own = input.responderRelative;
  if (vector.mtcRevision) {
    input.relative.policy.mtcRevision = vector.mtcRevision;
    own.policy.mtcRevision = vector.mtcRevision;
  }
  if (vector.targetFormat !== undefined)
    input.relative.policy.landmarkPublicationFormat = vector.targetFormat;
  if (vector.responderFormat !== undefined)
    own.policy.landmarkPublicationFormat = vector.responderFormat;
  const reads = {};
  const oneRead = (object, field, later) => {
    const first = object[field];
    reads[field] = 0;
    Object.defineProperty(object, field, {get() {
      reads[field]++;
      return reads[field] === 1 ? first : later;
    }});
  };
  switch (vector.mutation) {
    case 'missing-receipt': delete input.admittedReceipt; break;
    case 'bad-target-response': input.relative.ldpResponseBytes = b64(ldp.responses.alteredSignature.base64); break;
    case 'bad-responder-checkpoint':
      own.checkpointSignatures = checkpointSignatures('responderCheckpointsOtherMirror'); break;
    case 'other-publication': own.landmarkPublication = b64(inputs.otherPublication); break;
    case 'other-source-policy': own.policy.landmarkPublicationSha256 = '00'.repeat(32); break;
    case 'other-ca-key':
      own.policy.cosigners[1].publicKeySpkiBase64 =
        inputs.otherStandalonePolicy.cosigners[1].publicKeySpkiBase64;
      break;
    case 'roles-reordered': own.policy.requiredRoles.reverse(); break;
    case 'ranges-reordered': {
      const ranges = [{start: '0', end: '1'}, {start: '2', end: '3'}];
      input.relative.policy.revokedRanges = structuredClone(ranges);
      own.policy.revokedRanges = ranges.reverse();
      break;
    }
    case 'range-union-equivalent':
      input.relative.policy.revokedRanges = [{start: '0', end: '2'}];
      own.policy.revokedRanges = [{start: '0', end: '1'}, {start: '1', end: '2'}];
      break;
    case 'other-required-role': own.policy.requiredRoles = ['ca']; break;
    case 'other-revoked-range': own.policy.revokedRanges = [{start: '0', end: '1'}]; break;
    case 'missing-proof': delete input.responderRelative; break;
    case 'both-proofs': input.responderMtcPolicy = structuredClone(inputs.standalonePolicy); break;
    case 'proof-without-cert': delete input.responderDer; break;
    case 'nested-mixed-proof': own.ldpResponseBytes = b64(ldp.responses.valid.base64); break;
    case 'nested-ldp-only':
      input.responderRelative = {ldpResponseBytes: b64(ldp.responses.valid.base64)};
      break;
    case 'other-subtree': input.responderDer = der('responder-relative-other-subtree'); break;
    case 'other-record':
      input.recordDer = der('ocsp-relative-target-by-standalone-responder');
      input.admittedReceipt.recordSha256 = objects['ocsp-relative-target-by-standalone-responder'].sha256;
      break;
    case 'alternate-signer': input.ocspSignerDer = der('ca'); break;
    case 'uncopyable-policy': own.policy.uncloneable = () => {}; break;
    case 'missing-publication': delete own.landmarkPublication; break;
    case 'policy-frozen-before-publication': {
      const first = own.landmarkPublication;
      own.policy.landmarkPublicationSha256 = '00'.repeat(32);
      reads.landmarkPublication = 0;
      Object.defineProperty(own, 'landmarkPublication', {get() {
        reads.landmarkPublication++;
        own.policy.landmarkPublicationSha256 = inputs.relativePolicy.landmarkPublicationSha256;
        return first;
      }});
      break;
    }
    case 'policy-frozen-before-ldp-selector': {
      own.policy.landmarkPublicationSha256 = '00'.repeat(32);
      reads.ldpResponseBytes = 0;
      Object.defineProperty(own, 'ldpResponseBytes', {get() {
        reads.ldpResponseBytes++;
        own.policy.landmarkPublicationSha256 = inputs.relativePolicy.landmarkPublicationSha256;
        return undefined;
      }});
      break;
    }
    case 'bytes-frozen-before-record': {
      const first = input.recordDer;
      reads.recordDer = 0;
      Object.defineProperty(input, 'recordDer', {get() {
        reads.recordDer++;
        own.landmarkPublication.fill(0);
        return first;
      }});
      break;
    }
    case 'single-read':
      oneRead(input, 'responderRelative', undefined);
      oneRead(own, 'ldpResponseBytes', Buffer.alloc(0));
      oneRead(own, 'policy', null);
      oneRead(own, 'landmarkPublication', Buffer.alloc(0));
      oneRead(own, 'referenceCheckpoint', null);
      oneRead(own, 'checkpointSignatures', []);
      oneRead(own, 'subtreeConsistencyProof', Buffer.alloc(0));
      break;
  }
  let actual, result;
  try {
    result = assessRawMtcStatus(input);
    actual = result.reasons[0] ?? result.decision;
  } catch (error) {
    if (!error.code) throw error;
    actual = error.code;
  }
  assert.equal(actual, vector.expected);
  if (Object.keys(reads).length)
    for (const count of Object.values(reads)) assert.equal(count, 1);
  if (actual === 'GOOD') {
    assert.equal(result.status, 'GOOD');
    assert.equal(result.mtcRevision, vector.mtcRevision ?? '08');
  }
});
