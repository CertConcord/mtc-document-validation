import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-cades-mldsa.json');
const vectors = load('raw-cades-mldsa-cases.json');
const b64 = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');

test('ML-DSA signer corpus records exact bytes and public keys', () => {
  assert.equal(corpus.format, 'original-cades-mldsa-signer-corpus-v1');
  assert.equal(vectors.format, 'original-cades-mldsa-signer-cases-v1');
  for (const item of [corpus.document, ...Object.values(corpus.certificates), ...Object.values(corpus.signedData),
    ...Object.values(corpus.pdfs)]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(sha(b64(item)), item.sha256);
  }
  assert.equal(sha(Buffer.from(corpus.mtcPolicy.cosigners[0].publicKeySpkiBase64, 'base64')),
    corpus.publicKeySha256['ca-mldsa87']);
});

// The context signature is genuine: node:crypto verify(null, ...) without a
// context rejects it, and it verifies with the context. The signature is the
// last 4627 bytes of the SignedData; the signed attributes are recorded.
test('the ML-DSA-87 context signer signature verifies only with its context', () => {
  const spki = Buffer.from(corpus.inputs.signerSpkiBase64, 'base64');
  assert.equal(sha(spki), corpus.publicKeySha256['signer-mldsa87']);
  assert.ok(b64(corpus.certificates['ml-dsa-87']).includes(spki));
  const key = createPublicKey({key: spki, format: 'der', type: 'spki'});
  const attributes = Buffer.from(corpus.inputs.signedAttributesHex, 'hex');
  const context = b64(corpus.signedData['cades-mldsa87-context']).subarray(-4627);
  assert.equal(verify(null, attributes, key, b64(corpus.signedData['cades-mldsa87']).subarray(-4627)), true);
  assert.equal(verify(null, attributes, key, context), false);
  assert.equal(verify(null, attributes, {key, context: Buffer.from('cades')}, context), true);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessCadesMtcSignature({signedDataDer: b64(corpus.signedData[vector.signedData]),
    documentDer: b64(corpus.document), certificateDer: b64(corpus.certificates[vector.certificate]),
    mtcPolicy: corpus.mtcPolicy});
  assert.equal(result.reason ?? result.decision, vector.expected);
  if (vector.expected === 'CADES_BOUND_CLAIMS') {
    assert.equal(result.certificateSha256, corpus.certificates[vector.certificate].sha256);
    assert.equal(result.mtcRevision, '08');
  }
});

for (const vector of vectors.padesCases) test(vector.id, () => {
  const result = assessPadesMtcSignature({pdfBytes: b64(corpus.pdfs[vector.pdf]),
    certificateDer: b64(corpus.certificates[vector.certificate]), mtcPolicy: corpus.mtcPolicy});
  assert.equal(result.reason ?? result.decision, vector.expected);
});
