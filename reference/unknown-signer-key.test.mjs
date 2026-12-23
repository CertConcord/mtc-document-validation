import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-unknown-signer-key.json');
const vectors = load('raw-unknown-signer-key-cases.json');
const b64 = item => Buffer.from(item.base64, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const certificateDer = b64(corpus.certificate);

test('the certificate is issuance-proven and its subject key cannot be parsed by the platform', () => {
  assert.equal(corpus.format, 'original-unknown-signer-key-corpus-v1');
  assert.equal(vectors.format, 'original-unknown-signer-key-cases-v1');
  for (const item of [corpus.document, corpus.certificate, corpus.signedData, corpus.pdf]) {
    assert.equal(b64(item).length, item.bytes);
    assert.equal(sha(b64(item)), item.sha256);
  }
  assert.equal(sha(Buffer.from(corpus.jws.json, 'utf8')), corpus.jws.sha256);
  assert.equal(assessRawMtcIssuance({certificateDer, policy: corpus.mtcPolicy}).decision, 'ISSUANCE_PROVEN');
  const spkiAt = certificateDer.indexOf(Buffer.from('060b2b0601040183b2238e3109', 'hex')) - 4;
  assert.throws(() => createPublicKey({key: certificateDer.subarray(spkiAt, spkiAt + 2 + certificateDer[spkiAt + 1]),
    format: 'der', type: 'spki'}));
});

const run = {
  cades: () => assessCadesMtcSignature({signedDataDer: b64(corpus.signedData), documentDer: b64(corpus.document),
    certificateDer, mtcPolicy: corpus.mtcPolicy}),
  pades: () => assessPadesMtcSignature({pdfBytes: b64(corpus.pdf), certificateDer, mtcPolicy: corpus.mtcPolicy}),
  jades: () => assessJadesMtcSignature({jwsJson: corpus.jws.json, certificateDer, mtcPolicy: corpus.mtcPolicy})};
for (const vector of vectors.cases) test(vector.id, () => {
  const result = run[vector.format]();
  assert.equal(result.reason ?? result.decision, vector.expected);
});
