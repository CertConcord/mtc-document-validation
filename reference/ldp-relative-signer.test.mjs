import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessMtcSignerIssuance, captureMtcSignerRelative} from './raw-mtc-relative.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ldp-relative-signer.json');
const cases = load('raw-ldp-relative-signer-cases.json');
const issuance = load(corpus.issuanceCorpus);
const signed = load(corpus.documentCorpus);
const statusSigned = load(corpus.statusDocumentCorpus);
const b64 = value => Buffer.from(value, 'base64');
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const certificateDer = b64(issuance.certificate.base64);
const documentDer = b64(signed.document.base64);
const timestampFor = source => {
  const tsa = load(source.timestampPolicy.corpus);
  const tsaDer = b64(tsa.objects.tsa.base64);
  const issuerDer = b64(tsa.objects['tsa-ca'].base64);
  return {tsaDer, issuerDer, policy: {tsaSha256: digest(tsaDer),
    issuerSha256: digest(issuerDer), policyOid: source.timestampPolicy.policyOid,
    maxAccuracyMicros: source.timestampPolicy.maxAccuracyMicros}};
};
const timestamp = timestampFor(signed);
const statusTimestamp = timestampFor(statusSigned);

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
  assert.equal(digest(b64(statusSigned.pdfs['pades-relative-b-t'].base64)),
    statusSigned.pdfs['pades-relative-b-t'].sha256);
  assert.equal(digest(b64(statusSigned.certificates.ed25519.certificate.base64)),
    corpus.padesBtCertificateSha256);
  assert.equal(digest(Buffer.from(signed.jws.jades.json)), signed.jws.jades.sha256);
});

for (const vector of cases.cases) test(vector.id, () => {
  const otherSource = vector.source === 'status';
  const source = otherSource ? statusSigned : signed;
  const relative = {policy: structuredClone(otherSource ? corpus.padesBtPolicy : corpus.policy),
    ldpResponseBytes: b64(corpus.responses[vector.response].base64)};
  const input = {certificateDer: otherSource
    ? b64(statusSigned.certificates.ed25519.certificate.base64)
    : vector.certificate === 'mldsa87'
      ? b64(signed.relativeMlDsa87.certificate.base64) : certificateDer, relative};
  const reads = {};
  if (vector.mutation === 'single-read') {
    for (const field of ['policy', 'ldpResponseBytes', 'landmarkPublication', 'referenceCheckpoint',
      'checkpointSignatures', 'subtreeConsistencyProof']) {
      const first = relative[field];
      reads[field] = 0;
      Object.defineProperty(relative, field, {get() {
        reads[field]++;
        return reads[field] === 1 ? first : Buffer.alloc(0);
      }});
    }
  }
  if (vector.mutation === 'source-digest') relative.policy.landmarkPublicationSha256 = '0'.repeat(64);
  if (vector.mutation === 'mixed-proof') relative.landmarkPublication = b64(issuance.publication.base64);
  if (vector.mutation === 'uncloneable-policy') relative.policy.unsupportedValue = () => {};
  if (vector.mutation === 'exported-reuse') input.relative = captureMtcSignerRelative(relative).relative;
  if (vector.mutation === 'lt') input.lt = {};
  if (vector.timestamp || vector.item.endsWith('-timestamp'))
    input.timestamp = otherSource ? statusTimestamp : timestamp;
  const assess = () => {
    if (vector.format === 'issuance')
      return assessMtcSignerIssuance(input).result;
    if (vector.format === 'cades') return assessCadesMtcSignature({...input,
      signedDataDer: b64(source.signedData[vector.item].base64),
      documentDer: b64(source.document.base64)});
    if (vector.format === 'pades') return assessPadesMtcSignature({...input,
      pdfBytes: b64(source.pdfs[vector.item].base64)});
    return assessJadesMtcSignature({...input, jwsJson: source.jws[vector.item].json});
  };
  let result, code;
  try {
    if (vector.mutation === 'exported-reuse') {
      const before = assess();
      assert.equal(before.decision, {cades: 'CADES_BOUND_CLAIMS',
        pades: 'PADES_BOUND_CLAIMS', jades: 'JADES_BOUND_CLAIMS'}[vector.format]);
      input.relative.landmarkPublication = b64(issuance.publication.base64);
    }
    result = assess();
    code = result.reason ?? result.decision;
  } catch (error) {
    if (!error.code) throw error;
    code = error.code;
  }
  assert.equal(code, vector.expected);
  if (vector.mutation === 'uncloneable-policy')
    assert.equal(result?.reason, 'MTC_LDP_POLICY');
  if (vector.mutation === 'single-read')
    for (const count of Object.values(reads)) assert.equal(count, 1);
  if (result && /_BOUND_CLAIMS$/.test(result.decision)) {
    assert.equal(result.issuance, 'RELATIVE');
    assert.equal(result.certificateSha256,
      otherSource ? corpus.padesBtCertificateSha256 : corpus.certificateSha256);
    assert.equal(result.relativeIssuance.proofSource, 'LDP_RESPONSE');
    assert.equal(result.relativeIssuance.responseSha256, corpus.responses[vector.response].sha256);
    assert.equal(result.relativeIssuance.referenceTreeSize, otherSource ? 1 : 3);
    assert.equal(result.relativeIssuance.proofCount, otherSource ? 1 : 2);
    assert.deepEqual(result.relativeIssuance.admittedRoles, ['ca', 'mirror']);
    assert.equal(result.relativeIssuance.landmarkPublicationSha256,
      otherSource ? corpus.padesBtPolicy.landmarkPublicationSha256
        : corpus.policy.landmarkPublicationSha256);
    if (vector.id === 'ldp-signer-pades-b-t')
      assert.ok(result.timestamp?.genTime);
  }
});
