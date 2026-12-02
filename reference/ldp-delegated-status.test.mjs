import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ldp-delegated-status.json');
const cases = load('raw-ldp-delegated-status-cases.json');
const source = load(corpus.statusCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = value => createHash('sha256').update(value).digest('hex');
const der = name => b64(source.objects[name].derBase64);
const response = name => b64(corpus.responses[name].base64);
const sourceId = 'independent-status-archive';

test('original LDP response, distinct responder and nonempty consistency path are fixed', () => {
  assert.equal(corpus.format, 'original-ldp-delegated-status-corpus-v1');
  assert.equal(cases.format, 'original-ldp-delegated-status-cases-v1');
  for (const [name, item] of Object.entries(corpus.responses)) {
    assert.equal(response(name).length, item.bytes, name);
    assert.equal(sha(response(name)), item.sha256, name);
  }
  for (const [name, digest] of [
    [corpus.targetId, corpus.source.certificateSha256],
    [corpus.recordId, corpus.source.recordSha256],
    [corpus.responderId, corpus.source.responderSha256]
  ]) assert.equal(sha(der(name)), digest);
  assert.notEqual(corpus.source.responderSha256, corpus.source.certificateSha256);
  assert.notEqual(corpus.source.responderSha256, source.objects.ca.sha256);
  assert.equal(sha(b64(source.inputs.publication)), corpus.source.landmarkPublicationSha256);
  assert.equal(source.inputs.targetConsistencyHex.length / 2, 32);
  const bound = assessRawMtcLdpResponse({certificateDer: der(corpus.targetId),
    responseBytes: response('valid'), policy: structuredClone(corpus.policy)});
  assert.equal(bound.decision, 'LDP_RELATIVE_ISSUANCE_BOUND');
  assert.equal(bound.responseSha256, corpus.responses.valid.sha256);
  assert.equal(bound.checkpointTreeSize, corpus.source.checkpointTreeSize);
  assert.equal(bound.checkpointRootSha256, corpus.source.checkpointRootHex);
  assert.equal(bound.proofCount, 1);
  assert.deepEqual(new Set(bound.admittedRoles), new Set(['ca', 'mirror']));
});

function statusInput() {
  return {kind: 'OCSP', recordDer: der(corpus.recordId),
    targetDer: der(corpus.targetId), issuerDer: der('ca'),
    responderDer: der(corpus.responderId),
    responderMtcPolicy: structuredClone(source.inputs.standalonePolicy),
    stateAt: 1780360200, knownAt: 1780444800,
    policy: {issuerSha256: source.objects.ca.sha256, sourceId,
      compromiseMode: 'use-invalidity-date'},
    admittedReceipt: {recordSha256: corpus.source.recordSha256,
      observedAt: 1780362000, sourceId},
    relative: {policy: structuredClone(corpus.policy), ldpResponseBytes: response('valid')}};
}

for (const vector of cases.cases) test(vector.id, () => {
  const input = statusInput();
  const reads = {};
  const oneRead = (object, name, later) => {
    const first = object[name];
    reads[name] = 0;
    Object.defineProperty(object, name, {get() {
      reads[name]++;
      return reads[name] === 1 ? first : later;
    }});
  };
  switch (vector.mutation) {
    case 'missing-receipt': delete input.admittedReceipt; break;
    case 'altered-signature': input.relative.ldpResponseBytes = response('alteredSignature'); break;
    case 'wrong-source': input.relative.policy.landmarkPublicationSha256 = '00'.repeat(32); break;
    case 'other-cosigner-key':
      input.responderMtcPolicy = structuredClone(source.inputs.otherStandalonePolicy); break;
    case 'missing-responder-policy': delete input.responderMtcPolicy; break;
    case 'missing-responder-cert': delete input.responderDer; break;
    case 'wrong-responder-cert': input.responderDer = der('responder-standalone-renewed'); break;
    case 'other-signer-record':
      input.recordDer = der('ocsp-relative-target-by-relative-responder');
      input.admittedReceipt.recordSha256 = source.objects['ocsp-relative-target-by-relative-responder'].sha256;
      break;
    case 'relative-form-responder':
      input.recordDer = der('ocsp-relative-target-by-relative-responder');
      input.admittedReceipt.recordSha256 = source.objects['ocsp-relative-target-by-relative-responder'].sha256;
      input.responderDer = der('responder-relative');
      break;
    case 'alternate-ocsp-signer': input.ocspSignerDer = der('ca'); break;
    case 'crl-mode': input.kind = 'CRL'; break;
    case 'uncopyable-policy': input.relative.policy.uncloneable = () => {}; break;
    case 'uncopyable-responder-policy': input.responderMtcPolicy.uncloneable = () => {}; break;
    case 'direct-ca':
      input.recordDer = der('ocsp-relative-target-by-ca');
      input.admittedReceipt.recordSha256 = source.objects['ocsp-relative-target-by-ca'].sha256;
      delete input.responderDer;
      delete input.responderMtcPolicy;
      break;
    case 'policy-mutated-after-capture': {
      const first = input.responderDer;
      input.relative.policy.landmarkPublicationSha256 = '00'.repeat(32);
      reads.responderDer = 0;
      Object.defineProperty(input, 'responderDer', {get() {
        reads.responderDer++;
        input.relative.policy.landmarkPublicationSha256 = corpus.policy.landmarkPublicationSha256;
        return first;
      }});
      break;
    }
    case 'responder-policy-mutated-after-capture': {
      const first = input.recordDer;
      reads.recordDer = 0;
      Object.defineProperty(input, 'recordDer', {get() {
        reads.recordDer++;
        input.responderMtcPolicy.cosigners[0].idHex = '7f7f';
        return first;
      }});
      break;
    }
    case 'single-read':
      oneRead(input, 'kind', 'CRL');
      oneRead(input, 'responderDer', undefined);
      oneRead(input, 'responderMtcPolicy', undefined);
      oneRead(input.relative, 'policy', null);
      oneRead(input.relative, 'ldpResponseBytes', Buffer.alloc(0));
      break;
  }
  let result, actual;
  try {
    result = assessRawMtcStatus(input);
    actual = result.reasons[0] ?? result.decision;
  } catch (error) {
    if (!error.code) throw error;
    actual = error.code;
  }
  assert.equal(actual, vector.expected);
  if (vector.mutation === 'single-read' || vector.mutation === 'policy-mutated-after-capture' ||
      vector.mutation === 'responder-policy-mutated-after-capture')
    for (const count of Object.values(reads)) assert.equal(count, 1);
  if (actual === 'GOOD') {
    assert.equal(result.status, 'GOOD');
    assert.equal(result.mtcRevision, '08');
  }
});
