import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ldp-relative-document-ers.json');
const cases = load('raw-ldp-relative-document-ers-cases.json');
const base = load(corpus.baseCorpus);
const archive = load(corpus.archiveCorpus);
const tsa = load(base.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const bytes = item => b64(item.base64);
const sha = value => createHash('sha256').update(value).digest('hex');
const certificateDer = bytes(base.certificates.target);
const documentDer = bytes(base.document);
const issuerDer = bytes(base.certificates.caSigning);

function input() {
  const timestamp = {tsaDer: b64(tsa.objects.tsa.base64),
    issuerDer: b64(tsa.objects['tsa-ca'].base64),
    policy: {tsaSha256: tsa.objects.tsa.sha256,
      issuerSha256: tsa.objects['tsa-ca'].sha256, ...base.timestampPolicy}};
  const relative = {policy: structuredClone(base.ldpPolicy),
    ldpResponseBytes: bytes(base.responses.valid)};
  const responderRelative = {policy: structuredClone(base.source.responderPolicy),
    landmarkPublication: bytes(base.source.landmarkPublication),
    referenceCheckpoint: {treeSize: base.source.reference.treeSize,
      rootHash: Buffer.from(base.source.reference.rootHashHex, 'hex')},
    checkpointSignatures: base.source.responderSignatures.map(item => ({idHex: item.idHex,
      message: b64(item.message), signature: b64(item.signature)})),
    subtreeConsistencyProof: Buffer.from(base.source.responderConsistencyHex, 'hex')};
  const statusReceipts = Object.fromEntries(['good', 'direct', 'directRevoked'].map(name => {
    const recordSha256 = base.records[name].sha256;
    return [recordSha256, {recordSha256, observedAt: base.status.observedAt,
      sourceId: base.status.sourceId}];
  }));
  return {documentDer, certificateDer, relative, timestamp, archive: timestamp,
    evidence: timestamp,
    lt: {issuerDer, evaluatedAt: base.status.evaluatedAt,
      statusPolicy: {issuerSha256: sha(issuerDer), sourceId: base.status.sourceId,
        compromiseMode: 'use-invalidity-date'},
      statusReceipts, responderDer: bytes(base.certificates.responder), responderRelative}};
}

test('external evidence originals retain exact CMS bytes and case inventory', () => {
  assert.equal(corpus.format, 'original-ldp-relative-document-ers-v1');
  assert.equal(cases.format, 'original-ldp-relative-document-ers-cases-v1');
  assert.equal(corpus.baseCorpus, 'raw-ldp-relative-document-status.json');
  assert.equal(corpus.archiveCorpus, 'raw-ldp-relative-document-archive.json');
  assert.equal(new Set(cases.cases.map(item => item.id)).size, cases.cases.length);
  assert.equal(cases.cases.length, 7);
  for (const item of Object.values(corpus.signedData)) {
    assert.equal(bytes(item).length, item.bytes);
    assert.equal(sha(bytes(item)), item.sha256);
  }
  assert.equal(archive.signedData.good.sha256,
    '3c8bfbf2d99223068fd2c1551f4b8ab0e6538a859a297f81750eb1d6ffac7ccf');
});

for (const vector of cases.cases) test(vector.id, () => {
  const result = assessCadesMtcSignature({...input(),
    signedDataDer: bytes(corpus.signedData[vector.item])});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.expected === 'CADES_ERS_BOUND_CLAIMS') {
    assert.equal(result.certificateSha256, base.certificates.target.sha256);
    assert.equal(result.relativeIssuance.proofSource, 'LDP_RESPONSE');
    assert.equal(result.relativeIssuance.responseSha256, base.responses.valid.sha256);
    assert.equal(result.longTerm.statusRecords.length, 2);
    assert.equal(result.archiveTimestamps.length, 1);
    assert.equal(result.evidenceRecords.length, 1);
    assert.equal(result.evidenceRecords[0].stamps, vector.stamps);
  }
});
