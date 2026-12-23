import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const archive = load('raw-ldp-relative-document-archive.json');
const cases = load('raw-ldp-relative-document-archive-cases.json');
const corpus = load(archive.baseCorpus);
const tsa = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const bytes = item => b64(item.base64);
const sha = value => createHash('sha256').update(value).digest('hex');
const certificateDer = bytes(corpus.certificates.target);
const documentDer = bytes(corpus.document);

function inputs(issuerName) {
  const issuerDer = bytes(corpus.certificates[issuerName ?? 'issuer']);
  const responderDer = bytes(corpus.certificates.responder);
  const relative = {policy: structuredClone(corpus.ldpPolicy),
    ldpResponseBytes: bytes(corpus.responses.valid)};
  const responderRelative = {policy: structuredClone(corpus.source.responderPolicy),
    landmarkPublication: bytes(corpus.source.landmarkPublication),
    referenceCheckpoint: {treeSize: corpus.source.reference.treeSize,
      rootHash: Buffer.from(corpus.source.reference.rootHashHex, 'hex')},
    checkpointSignatures: corpus.source.responderSignatures.map(item => ({idHex: item.idHex,
      message: b64(item.message), signature: b64(item.signature)})),
    subtreeConsistencyProof: Buffer.from(corpus.source.responderConsistencyHex, 'hex')};
  const statusReceipts = Object.fromEntries(['good', 'direct', 'directRevoked'].map(name => {
    const recordSha256 = corpus.records[name].sha256;
    return [recordSha256, {recordSha256, observedAt: corpus.status.observedAt,
      sourceId: corpus.status.sourceId}];
  }));
  const timestamp = {tsaDer: b64(tsa.objects.tsa.base64),
    issuerDer: b64(tsa.objects['tsa-ca'].base64),
    policy: {tsaSha256: tsa.objects.tsa.sha256,
      issuerSha256: tsa.objects['tsa-ca'].sha256, ...corpus.timestampPolicy}};
  return {certificateDer, relative, timestamp, archive: timestamp,
    lt: {issuerDer, evaluatedAt: corpus.status.evaluatedAt,
      statusPolicy: {issuerSha256: sha(issuerDer), sourceId: corpus.status.sourceId,
        compromiseMode: 'use-invalidity-date'},
      statusReceipts, responderDer, responderRelative}};
}

test('retained archive originals have exact bytes and bounded case inventory', () => {
  assert.equal(archive.format, 'original-ldp-relative-document-archive-v1');
  assert.equal(cases.format, 'original-ldp-relative-document-archive-cases-v1');
  assert.equal(archive.baseCorpus, 'raw-ldp-relative-document-status.json');
  assert.equal(cases.cases.length, 9);
  for (const group of [archive.signedData, archive.pdfs, archive.jws])
    for (const item of Object.values(group)) {
      const original = item.base64 ? bytes(item) : Buffer.from(item.json);
      assert.equal(original.length, item.bytes);
      assert.equal(sha(original), item.sha256);
    }
  assert.equal(new Set(cases.cases.map(item => item.id)).size, cases.cases.length);
});

const assess = (vector, input) => {
  let result;
  if (vector.format === 'cades') result = assessCadesMtcSignature({...input,
    signedDataDer: bytes(archive.signedData[vector.item]), documentDer});
  else if (vector.format === 'pades') result = assessPadesMtcSignature({...input,
    pdfBytes: bytes(archive.pdfs[vector.item])});
  else if (vector.format === 'jades') result = assessJadesMtcSignature({...input,
    jwsJson: archive.jws[vector.item].json});
  else assert.fail(`unknown format ${vector.format}`);
  return result;
};

for (const vector of cases.cases) test(vector.id, () => {
  const result = assess(vector, inputs(vector.issuer));
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.expected.endsWith('_LTA_BOUND_CLAIMS')) {
    assert.equal(result.certificateSha256, corpus.certificates.target.sha256);
    assert.equal(result.relativeIssuance.proofSource, 'LDP_RESPONSE');
    assert.equal(result.relativeIssuance.responseSha256, corpus.responses.valid.sha256);
    assert.ok(result.longTerm.statusRecords.some(item => item.recordSha256 === corpus.records.good.sha256));
    assert.equal((result.archiveTimestamps ?? result.documentTimestamps).length, 1);
    assert.equal(result.longTerm.statusRecords.length, vector.item === 'mixed' ||
      (vector.format === 'cades' && vector.item === 'good') ? 2 : 1);
  }
});

test('an unavailable cosigner key is reported after every archive check', () => {
  for (const vector of cases.cases) {
    const input = inputs(vector.issuer);
    for (const {cosigners} of [input.relative.policy, input.lt.responderRelative.policy])
      delete cosigners.find(c => c.role === 'mirror').publicKeySpkiBase64;
    const result = assess(vector, input), bound = vector.expected.endsWith('_LTA_BOUND_CLAIMS');
    assert.equal(result.reason, bound ? 'MTC_CHECKPOINT_KEY_UNAVAILABLE' : vector.expected, vector.id);
    assert.equal(result.decision, bound ? 'INDETERMINATE' : 'REJECTED', vector.id);
  }
});
