import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-cades-mtc.json');
const vectors = load('raw-cades-mtc-cases.json');
const tsaCorpus = load(corpus.timestampPolicy.corpus);
const mtcCorpus = load('raw-mtc-der.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = id => b64(tsaCorpus.objects[id].base64);
const tsa = der(corpus.timestampPolicy.tsa), tsaIssuer = der(corpus.timestampPolicy.issuer);
const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer),
  tsaSha256: sha(tsa), policyOid: corpus.timestampPolicy.policyOid,
  maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
const certificate = name => name.startsWith('raw-mtc-der:')
  ? b64(mtcCorpus.objects[name.slice(12)].base64) : b64(corpus.certificates[name].base64);

test('original CAdES corpus is pinned and its MTC certificates prove issuance', () => {
  assert.equal(corpus.format, 'original-cades-mtc-signer-corpus-v1');
  assert.equal(vectors.format, 'original-cades-mtc-signer-cases-v1');
  for (const group of [corpus.signedData, corpus.certificates, {document: corpus.document}])
    for (const [id, item] of Object.entries(group)) {
      const bytes = b64(item.base64);
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(sha(bytes), item.sha256, id);
    }
  for (const id of Object.keys(corpus.certificates))
    assert.equal(assessRawMtcIssuance({certificateDer: certificate(id),
      policy: corpus.mtcPolicy}).decision, 'ISSUANCE_PROVEN', id);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const certificateDer = certificate(vector.certificate ?? 'signer');
  const result = assessCadesMtcSignature({signedDataDer: b64(corpus.signedData[vector.signedData].base64),
    documentDer: b64(corpus.document.base64), certificateDer, mtcPolicy: corpus.mtcPolicy,
    ...(vector.timestamp ? {timestamp} : {})});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.signedDataSha256, corpus.signedData[vector.signedData].sha256);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.expected === 'CADES_BOUND_CLAIMS') {
    assert.equal(result.certificateSha256, sha(certificateDer));
    assert.equal(result.mtcRevision, corpus.mtcPolicy.mtcRevision);
    assert.equal(result.signatureSha256, corpus.signedData[vector.signedData].signatureSha256);
    assert.equal(result.timestamp === null, !vector.timestamp);
  }
});
