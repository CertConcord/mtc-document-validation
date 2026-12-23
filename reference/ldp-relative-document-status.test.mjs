import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {DerError} from './der.mjs';
import {assessRawMtcLdpResponse} from './raw-mtc-ldp.mjs';
import {assessRawMtcStatus} from './raw-status.mjs';
import {assessCadesMtcSignature, assessLongTermValues} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ldp-relative-document-status.json');
const cases = load('raw-ldp-relative-document-status-cases.json');
const tsa = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = value => createHash('sha256').update(value).digest('hex');
const bytes = item => b64(item.base64);
const certificateDer = bytes(corpus.certificates.target);
const issuerDer = bytes(corpus.certificates.issuer);
const responderDer = bytes(corpus.certificates.responder);
const recordDer = bytes(corpus.records.good);
const timestamp = {tsaDer: b64(tsa.objects.tsa.base64), issuerDer: b64(tsa.objects['tsa-ca'].base64),
  policy: {tsaSha256: tsa.objects.tsa.sha256, issuerSha256: tsa.objects['tsa-ca'].sha256,
    ...corpus.timestampPolicy}};

function inputs() {
  const relative = {policy: structuredClone(corpus.ldpPolicy),
    ldpResponseBytes: bytes(corpus.responses.valid)};
  const responderRelative = {policy: structuredClone(corpus.source.responderPolicy),
    landmarkPublication: bytes(corpus.source.landmarkPublication),
    referenceCheckpoint: {treeSize: corpus.source.reference.treeSize,
      rootHash: Buffer.from(corpus.source.reference.rootHashHex, 'hex')},
    checkpointSignatures: corpus.source.responderSignatures.map(item => ({idHex: item.idHex,
      message: b64(item.message), signature: b64(item.signature)})),
    subtreeConsistencyProof: Buffer.from(corpus.source.responderConsistencyHex, 'hex')};
  const statusPolicy = {issuerSha256: sha(issuerDer), sourceId: corpus.status.sourceId,
    compromiseMode: 'use-invalidity-date'};
  const receipt = {recordSha256: corpus.status.recordSha256,
    observedAt: corpus.status.observedAt, sourceId: corpus.status.sourceId};
  const lt = {issuerDer, evaluatedAt: corpus.status.evaluatedAt,
    statusPolicy, statusReceipts: {[receipt.recordSha256]: receipt},
    responderDer, responderRelative};
  return {relative, lt};
}

test('original retained response, signed status, and three document containers retain exact bytes', () => {
  assert.equal(corpus.format, 'original-ldp-relative-document-status-v1');
  assert.equal(cases.format, 'original-ldp-relative-document-status-cases-v1');
  for (const group of [corpus.certificates, corpus.records, corpus.responses,
    corpus.signedData, corpus.pdfs, {document: corpus.document, publication: corpus.source.landmarkPublication}])
    for (const item of Object.values(group)) {
      assert.equal(bytes(item).length, item.bytes);
      assert.equal(sha(bytes(item)), item.sha256);
    }
  for (const item of Object.values(corpus.jws)) {
    assert.equal(Buffer.byteLength(item.json), item.bytes);
    assert.equal(sha(Buffer.from(item.json)), item.sha256);
  }
  assert.equal(certificateDer.equals(responderDer), false);
  const {relative, lt} = inputs();
  assert.equal(assessRawMtcLdpResponse({certificateDer, responseBytes: relative.ldpResponseBytes,
    policy: relative.policy}).decision, 'LDP_RELATIVE_ISSUANCE_BOUND');
  const status = assessRawMtcStatus({kind: 'OCSP', recordDer, targetDer: certificateDer,
    issuerDer, responderDer, responderRelative: lt.responderRelative,
    stateAt: corpus.status.observedAt + 1200, knownAt: corpus.status.evaluatedAt,
    policy: lt.statusPolicy, admittedReceipt: lt.statusReceipts[corpus.status.recordSha256], relative});
  assert.equal(status.decision, 'GOOD');
  const altered = bytes(corpus.records.alteredSignature);
  const changed = assessRawMtcStatus({kind: 'OCSP', recordDer: altered,
    targetDer: certificateDer, issuerDer, responderDer, responderRelative: lt.responderRelative,
    stateAt: corpus.status.observedAt + 1200, knownAt: corpus.status.evaluatedAt,
    policy: lt.statusPolicy, admittedReceipt: {recordSha256: sha(altered),
      observedAt: corpus.status.observedAt, sourceId: corpus.status.sourceId}, relative});
  assert.equal(changed.reasons[0], 'OCSP_SIGNATURE_INVALID');
});

for (const vector of cases.cases) test(vector.id, () => {
  const {relative, lt} = inputs();
  if (vector.target === 'direct') {
    // The same signer through the retained checkpoint; its proof is the one hash the response carries last.
    const response = relative.ldpResponseBytes;
    delete relative.ldpResponseBytes;
    Object.assign(relative, lt.responderRelative, {policy: structuredClone(lt.responderRelative.policy),
      subtreeConsistencyProof: Buffer.from(response.subarray(-32))});
  }
  if (vector.keys === 'responder-only') {
    // Both policies list a second mirror without a key, and only the responder's checkpoint carries its cosignature.
    for (const policy of [relative.policy, lt.responderRelative.policy]) policy.cosigners.push({idHex: '0105', role: 'mirror'});
    const row = lt.responderRelative.checkpointSignatures[1], name = Buffer.from('oid/1.3.6.1.4.1.1.3');
    assert.equal(row.idHex, '0103');
    row.idHex = '0105';
    row.message[row.message.indexOf(name) + name.length - 1] = 0x35;
  } else if (vector.keys) for (const policy of [relative.policy, lt.responderRelative.policy]) {
    const mirror = policy.cosigners.find(c => c.role === 'mirror'), at = corpus.status.evaluatedAt;
    if (vector.keys === 'absent') delete mirror.publicKeySpkiBase64;
    else {
      Object.assign(mirror, {keyNotBefore: '0', keyNotAfter: String(vector.keys === 'expired' ? at - 1 : at)});
      policy.keyStateTime = String(vector.keys === 'other-time' ? at - 1 : at);
    }
  }
  if (vector.compromise) {
    // The mirror's operator was compromised later. The target's cosignature is in the response, the responder's in its checkpoint.
    const {signature} = lt.responderRelative.checkpointSignatures[1], response = relative.ldpResponseBytes;
    const head = Buffer.concat([Buffer.from([2, 1, 3]), Buffer.from([signature.length >> 8, signature.length & 0xff])]);
    const at = response.indexOf(head) + head.length;
    assert.ok(at > head.length);
    const hashes = [sha(response.subarray(at, at + signature.length)), sha(signature)];
    [relative.policy, lt.responderRelative.policy].forEach((policy, i) => {
      policy.cosigners.forEach(c => { c.operatorId = `${c.role}.example`; });
      policy.cosigners.find(c => c.role === 'mirror').compromisedAt = '1000';
      Object.assign(policy, {independentThreshold: 1, failureBound: 0});
      if (vector.compromise === 'both' || (vector.compromise === 'target' && i === 0))
        policy.cosignatureTimeEvidence = [{signatureHash: hashes[i], upperBound: '999'}];
    });
  }
  if (vector.mutation === 'no-receipt') delete lt.statusReceipts;
  if (vector.mutation === 'wrong-receipt')
    lt.statusReceipts[corpus.status.recordSha256].recordSha256 = '0'.repeat(64);
  if (vector.mutation === 'responder-signature') lt.responderRelative.checkpointSignatures[0].signature[0] ^= 1;
  if (vector.mutation === 'target-response') relative.ldpResponseBytes = bytes(corpus.responses.alteredSignature);
  if (vector.mutation === 'responder-source')
    lt.responderRelative.landmarkPublication = Buffer.from('1\n2 1830297601\n0 0\n');
  if (vector.mutation === 'no-responder-proof') delete lt.responderRelative;
  if (vector.mutation === 'two-responder-proofs') lt.responderMtcPolicy = structuredClone(corpus.source.responderPolicy);
  if (vector.mutation === 'early-receipt')
    lt.statusReceipts[corpus.status.recordSha256].observedAt = 1796000000;
  if (vector.mutation === 'late-receipt')
    lt.statusReceipts[corpus.status.recordSha256].observedAt = corpus.status.evaluatedAt + 1;
  if (vector.mutation === 'wrong-receipt-source')
    lt.statusReceipts[corpus.status.recordSha256].sourceId = 'unadmitted-source';
  if (vector.mutation === 'duplicate-responder-certificate') lt.responderDer = issuerDer;
  if (vector.mutation === 'null-responder') lt.responderDer = null;
  if (vector.mutation === 'nonbytes-responder') lt.responderDer = {length: responderDer.length};
  let responderReads = 0;
  if (vector.mutation === 'single-read-responder') Object.defineProperty(lt, 'responderDer', {
    enumerable: true, get() {
      responderReads++;
      if (responderReads > 1) throw Error('responderDer read twice');
      return responderDer;
    }
  });
  if (vector.issuer === 'caSigning') {
    lt.issuerDer = bytes(corpus.certificates.caSigning);
    lt.statusPolicy.issuerSha256 = sha(lt.issuerDer);
    const direct = corpus.records.direct.sha256;
    lt.statusReceipts[direct] = {recordSha256: direct, observedAt: corpus.status.observedAt,
      sourceId: corpus.status.sourceId};
    const revoked = corpus.records.directRevoked.sha256;
    lt.statusReceipts[revoked] = {recordSha256: revoked, observedAt: corpus.status.observedAt,
      sourceId: corpus.status.sourceId};
  }
  const admitted = {certificateDer, relative, timestamp,
    ...(vector.withoutLt ? {} : {lt})};
  if (vector.format === 'longTerm') {
    const signed = assessCadesMtcSignature({...admitted, signedDataDer: bytes(corpus.signedData.mixed),
      documentDer: bytes(corpus.document)});
    assert.equal(signed.decision, 'CADES_LT_BOUND_CLAIMS');
    const late = bytes(corpus.records.directRevoked);
    const status = assessRawMtcStatus({kind: 'OCSP', recordDer: late, targetDer: certificateDer,
      issuerDer: lt.issuerDer, stateAt: corpus.status.evaluatedAt, knownAt: corpus.status.evaluatedAt,
      policy: lt.statusPolicy, admittedReceipt: lt.statusReceipts[corpus.records.directRevoked.sha256], relative});
    assert.equal(status.status, 'REVOKED');
    assert.equal(status.signerSha256, corpus.certificates.caSigning.sha256);
    assert.throws(() => assessLongTermValues({carried: [certificateDer, lt.issuerDer,
      timestamp.tsaDer, timestamp.issuerDer, responderDer],
      records: [{kind: 'OCSP', bytes: recordDer}], laterRecords: [{kind: 'OCSP', bytes: late}],
      lt: {...lt, relative}, timestamp, certificateDer, stamp: signed.timestamp}),
    error => error instanceof DerError && error.code === vector.expected);
    return;
  }
  let result;
  if (vector.format === 'cades') result = assessCadesMtcSignature({...admitted,
    signedDataDer: bytes(corpus.signedData[vector.item]), documentDer: bytes(corpus.document)});
  else if (vector.format === 'pades') result = assessPadesMtcSignature({...admitted,
    pdfBytes: bytes(corpus.pdfs[vector.item])});
  else result = assessJadesMtcSignature({...admitted, jwsJson: corpus.jws[vector.item].json});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (/_KEY_UNAVAILABLE$|_FAILURE_BOUND$/.test(vector.expected)) assert.equal(result.decision, 'INDETERMINATE');
  if (vector.compromise === 'both') assert.deepEqual(result.relativeIssuance.failedOperators, []);
  if (vector.keys === 'current') assert.equal(result.keyStateTime, String(corpus.status.evaluatedAt));
  if (vector.mutation === 'single-read-responder') assert.equal(responderReads, 1);
  if (result.decision.endsWith('_LT_BOUND_CLAIMS')) {
    assert.equal(result.certificateSha256, corpus.certificates.target.sha256);
    assert.equal(result.relativeIssuance.proofSource, vector.target === 'direct' ? undefined : 'LDP_RESPONSE');
    assert.equal(result.relativeIssuance.responseSha256, vector.target === 'direct' ? undefined : corpus.responses.valid.sha256);
    assert.ok(result.longTerm.statusRecords.some(item => item.recordSha256 === corpus.records.good.sha256));
  }
});

test('a status record of a delegate with an unavailable key shows neither GOOD nor REVOKED', () => {
  const run = absent => {
    const {relative, lt} = inputs();
    const {timestamp: stamp} = assessCadesMtcSignature({certificateDer, relative, timestamp, lt,
      signedDataDer: bytes(corpus.signedData.lt), documentDer: bytes(corpus.document)});
    if (absent) for (const {cosigners} of [relative.policy, lt.responderRelative.policy])
      delete cosigners.find(c => c.role === 'mirror').publicKeySpkiBase64;
    return assessLongTermValues({carried: [certificateDer, issuerDer, timestamp.tsaDer, timestamp.issuerDer, responderDer],
      records: [{kind: 'OCSP', bytes: recordDer}], lt: {...lt, relative}, timestamp, certificateDer, stamp});
  };
  const open = run(true), proven = run(false);
  assert.deepEqual(open.statusRecords.map(r => r.status), ['UNPROVEN']);
  assert.equal(open.issuanceOpen, 'MTC_CHECKPOINT_KEY_UNAVAILABLE');
  assert.deepEqual(proven.statusRecords.map(r => r.status), ['GOOD']);
  assert.equal(proven.issuanceOpen, undefined);
});
