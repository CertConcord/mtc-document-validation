import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, X509Certificate} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessRawTimestampToken} from './raw-timestamp.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ess-sha512.json');
const vectors = load('raw-ess-sha512-cases.json');
const b64 = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const certificateDer = b64(corpus.certificates.signer);

test('ESS SHA-512 corpus records exact bytes, ML-DSA-87 keys and issuance', () => {
  assert.equal(corpus.format, 'original-ess-sha512-corpus-v1');
  assert.equal(vectors.format, 'original-ess-sha512-cases-v1');
  for (const item of [corpus.document, corpus.covered, corpus.tsa, corpus.tsaIssuer, ...Object.values(corpus.certificates),
    ...Object.values(corpus.signedData), ...Object.values(corpus.pdfs), ...Object.values(corpus.tokens)]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(sha(b64(item)), item.sha256);
  }
  assert.equal(sha(Buffer.from(corpus.mtcPolicy.cosigners[0].publicKeySpkiBase64, 'base64')), corpus.publicKeySha256['mtc-ca']);
  for (const id of Object.keys(corpus.certificates))
    assert.equal(assessRawMtcIssuance({certificateDer: b64(corpus.certificates[id]), policy: corpus.mtcPolicy}).decision,
      'ISSUANCE_PROVEN', id);
  const ca = new X509Certificate(b64(corpus.tsaIssuer)), tsa = new X509Certificate(b64(corpus.tsa));
  assert.equal(ca.publicKey.asymmetricKeyType, 'ml-dsa-87');
  assert.equal(tsa.publicKey.asymmetricKeyType, 'ml-dsa-87');
  assert.ok(ca.verify(ca.publicKey) && tsa.verify(ca.publicKey));
  assert.equal(sha(tsa.publicKey.export({type: 'spki', format: 'der'})), corpus.publicKeySha256.tsa);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessCadesMtcSignature({signedDataDer: b64(corpus.signedData[vector.signedData]),
    documentDer: b64(corpus.document), certificateDer, mtcPolicy: corpus.mtcPolicy});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.signedDataSha256, corpus.signedData[vector.signedData].sha256);
  if (vector.expected === 'CADES_BOUND_CLAIMS') assert.equal(result.certificateSha256, sha(certificateDer));
});

for (const vector of vectors.padesCases) test(vector.id, () => {
  const result = assessPadesMtcSignature({pdfBytes: b64(corpus.pdfs[vector.pdf]), certificateDer, mtcPolicy: corpus.mtcPolicy});
  assert.equal(result.reason ?? result.decision, vector.expected);
});

for (const vector of vectors.timestampCases) test(vector.id, () => {
  const result = assessRawTimestampToken({tokenDer: b64(corpus.tokens[vector.token]), coveredDer: b64(corpus.covered),
    tsaDer: b64(corpus.tsa), issuerDer: b64(corpus.tsaIssuer), policy: corpus.timestampPolicy});
  assert.equal(result.decision === 'SIGNED_CLAIM' ? result.decision : result.reasons[0], vector.expected);
});
