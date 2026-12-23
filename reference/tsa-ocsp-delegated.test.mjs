import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-tsa-ocsp-delegated.json');
const vectors = load('raw-tsa-ocsp-delegated-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.tsas.rsa.corpus), mlCorpus = load(corpus.tsas.ml.corpus);
const rsaTsa = b64(rsaCorpus.objects[corpus.tsas.rsa.tsa].base64), rsaIssuer = b64(rsaCorpus.objects[corpus.tsas.rsa.issuer].base64);
const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const ml = {tsaDer: b64(mlCorpus.tsas[corpus.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies[corpus.tsas.ml.tsa]};
const lt = load('raw-cades-lt.json'), defaults = load('raw-cades-lt-cases.json').defaults;
const ca = b64(lt.certificates.ca.base64);
const ltInput = {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: lt.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: lt.crlDistributionPoint,
    compromiseMode: defaults.compromiseMode}};
const label = s => s.tsaStatus + (s.coveredBy === undefined ? '' : '>' + s.coveredBy);

test('delegated OCSP responder corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-tsa-ocsp-delegated-corpus-v1');
  assert.equal(vectors.format, 'original-tsa-ocsp-delegated-cases-v1');
  for (const item of Object.values(corpus.cades.signedData)) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessCadesMtcSignature({signedDataDer: b64(corpus.cades.signedData[vector.item].base64),
    documentDer: b64(lt.document.base64), certificateDer: b64(lt.certificates.target.base64), mtcPolicy: lt.mtcPolicy,
    timestamp: rsa, lt: ltInput, archive: [rsa, ml]});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.tsaStatus) assert.deepEqual(result.archiveTimestamps.map(label), vector.tsaStatus);
});
