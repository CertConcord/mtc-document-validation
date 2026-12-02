import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ldp-relative-signer.json');
const cases = load('raw-ldp-relative-signer-cases.json');
const issuance = load(corpus.issuanceCorpus);
const signed = load(corpus.documentCorpus);
const b64 = value => Buffer.from(value, 'base64');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const certificateDer = b64(issuance.certificate.base64);
const documentDer = b64(signed.document.base64);
const tsa = load(signed.timestampPolicy.corpus);
const tsaDer = b64(tsa.objects.tsa.base64);
const issuerDer = b64(tsa.objects['tsa-ca'].base64);
const timestamp = {tsaDer, issuerDer, policy: {tsaSha256: digest(tsaDer),
  issuerSha256: digest(issuerDer), policyOid: signed.timestampPolicy.policyOid,
  maxAccuracyMicros: signed.timestampPolicy.maxAccuracyMicros}};

test('retained response and three signed-document originals have fixed bytes', () => {
  assert.equal(corpus.format, 'original-ldp-relative-signer-corpus-v1');
  assert.equal(cases.format, 'original-ldp-relative-signer-cases-v1');
  assert.equal(digest(certificateDer), corpus.certificateSha256);
  assert.equal(digest(documentDer), corpus.documentSha256);
  for (const item of Object.values(corpus.responses)) {
    const bytes = b64(item.base64);
    assert.equal(bytes.length, item.bytes);
    assert.equal(digest(bytes), item.sha256);
  }
  for (const item of [signed.signedData.cades, signed.pdfs.pades])
    assert.equal(digest(b64(item.base64)), item.sha256);
  assert.equal(digest(Buffer.from(signed.jws.jades.json)), signed.jws.jades.sha256);
});

for (const vector of cases.cases) test(vector.id, () => {
  const relative = {policy: structuredClone(corpus.policy),
    ldpResponseBytes: b64(corpus.responses[vector.response].base64)};
  const input = {certificateDer: vector.certificate === 'mldsa87'
    ? b64(signed.relativeMlDsa87.certificate.base64) : certificateDer, relative};
  if (vector.mutation === 'source-digest') relative.policy.landmarkPublicationSha256 = '0'.repeat(64);
  if (vector.mutation === 'mixed-proof') relative.landmarkPublication = b64(issuance.publication.base64);
  if (vector.mutation === 'lt') input.lt = {};
  if (vector.mutation === 'timestamp' || vector.item.endsWith('-timestamp')) input.timestamp = timestamp;
  let result, code;
  try {
    if (vector.format === 'cades') result = assessCadesMtcSignature({...input,
      signedDataDer: b64(signed.signedData[vector.item].base64), documentDer});
    else if (vector.format === 'pades') result = assessPadesMtcSignature({...input,
      pdfBytes: b64(signed.pdfs[vector.item].base64)});
    else result = assessJadesMtcSignature({...input, jwsJson: signed.jws[vector.item].json});
    code = result.reason ?? result.decision;
  } catch (error) {
    if (!error.code) throw error;
    code = error.code;
  }
  assert.equal(code, vector.expected);
  if (result && /_BOUND_CLAIMS$/.test(result.decision)) {
    assert.equal(result.issuance, 'RELATIVE');
    assert.equal(result.certificateSha256, corpus.certificateSha256);
    assert.equal(result.relativeIssuance.proofSource, 'LDP_RESPONSE');
    assert.equal(result.relativeIssuance.responseSha256, corpus.responses[vector.response].sha256);
    assert.equal(result.relativeIssuance.referenceTreeSize, 3);
    assert.equal(result.relativeIssuance.proofCount, 2);
    assert.deepEqual(result.relativeIssuance.admittedRoles, ['ca', 'mirror']);
    assert.equal(result.relativeIssuance.landmarkPublicationSha256,
      corpus.policy.landmarkPublicationSha256);
  }
});
