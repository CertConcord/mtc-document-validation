import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-relative-signer.json');
const vectors = load('raw-relative-signer-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rel = load(corpus.relative.corpus);
const certificateDer = b64(rel.certificate.base64);
const tsa = load(corpus.timestampPolicy.corpus);
const tsaDer = b64(tsa.objects.tsa.base64), tsaIssuer = b64(tsa.objects['tsa-ca'].base64);
const timestamp = {tsaDer, issuerDer: tsaIssuer, policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(tsaIssuer),
  policyOid: corpus.timestampPolicy.policyOid, maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
// The Ed25519 signer's checkpoints come from raw-mtc-relative-mldsa.json, the ML-DSA-87
// signer's from this corpus; both certificates share the policy and landmark publication.
const relativeInput = signer => ({policy: structuredClone(rel.policies[corpus.relative.policy]),
  landmarkPublication: b64(rel.publication.base64),
  checkpointSignatures: signer === 'mldsa87'
    ? corpus.relativeMlDsa87.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)}))
    : corpus.relative.checkpoints.map(name => ({idHex: rel.checkpoints[name].idHex,
      message: b64(rel.checkpoints[name].message.base64), signature: b64(rel.checkpoints[name].signature.base64)})),
  subtreeConsistencyProof: Buffer.alloc(0)});

test('relative signer corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-relative-signer-corpus-v1');
  assert.equal(vectors.format, 'original-relative-signer-cases-v1');
  for (const item of [corpus.document, corpus.essOtherCertificate, corpus.relativeMlDsa87.certificate,
    ...Object.values(corpus.signedData), ...Object.values(corpus.pdfs)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const item of Object.values(corpus.jws)) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const relative = relativeInput(vector.signer);
  const input = {certificateDer: vector.signer === 'mldsa87' ? b64(corpus.relativeMlDsa87.certificate.base64) : certificateDer,
    relative};
  switch (vector.mutation) {
    case 'also-mtc-policy': input.mtcPolicy = {...relative.policy, representation: 'standalone'}; break;
    case 'standalone-policy': delete input.relative; input.mtcPolicy = {...relative.policy, representation: 'standalone'}; break;
    case 'publication-digest': relative.policy.landmarkPublicationSha256 = '0'.repeat(64); break;
    case 'mirror-missing': relative.checkpointSignatures = relative.checkpointSignatures.slice(0, 1); break;
    case 'lt-with-mtc-policy': input.lt = {issuerDer: tsaIssuer, evaluatedAt: 1, statusPolicy: {sourceId: 'x'},
      mtcPolicy: {...relative.policy, representation: 'standalone'}}; break;
  }
  if (vector.timestamp) input.timestamp = timestamp;
  let code, result;
  try {
    if (vector.format === 'cades')
      result = assessCadesMtcSignature({...input, signedDataDer: b64(corpus.signedData[vector.item].base64),
        documentDer: b64(corpus.document.base64)});
    else if (vector.format === 'pades')
      result = assessPadesMtcSignature({...input, pdfBytes: b64(corpus.pdfs[vector.item].base64)});
    else result = assessJadesMtcSignature({...input, jwsJson: corpus.jws[vector.item].json});
    code = result.reason ?? result.decision;
  } catch (error) {
    if (!error.code) throw error;
    code = error.code;
  }
  assert.equal(code, vector.expected);
  if (result && /_BOUND_CLAIMS$/.test(result.decision)) {
    assert.equal(result.issuance, 'RELATIVE');
    assert.equal(result.certificateSha256, vector.signer === 'mldsa87'
      ? corpus.relativeMlDsa87.certificate.sha256 : rel.certificate.sha256);
    assert.deepEqual(result.relativeIssuance.admittedRoles, ['ca', 'mirror']);
    assert.equal(result.relativeIssuance.landmarkPublicationSha256, rel.publication.sha256);
    assert.ok(!Object.hasOwn(result, 'VALID'));
    if (vector.timestamp) assert.ok(result.timestamp?.genTime);
  }
});

test('a standalone signing certificate reports its issuance form', () => {
  const ml = load('raw-cades-mldsa.json');
  const result = assessCadesMtcSignature({signedDataDer: b64(ml.signedData['cades-mldsa87'].base64),
    documentDer: b64(ml.document.base64), certificateDer: b64(ml.certificates['ml-dsa-87'].base64), mtcPolicy: ml.mtcPolicy});
  assert.equal(result.decision, 'CADES_BOUND_CLAIMS');
  assert.equal(result.issuance, 'STANDALONE');
  assert.ok(!Object.hasOwn(result, 'relativeIssuance'));
});
