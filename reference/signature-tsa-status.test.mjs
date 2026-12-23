import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-signature-tsa-status.json');
const vectors = load('raw-signature-tsa-status-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.tsas.rsa.corpus), mlCorpus = load(corpus.tsas.ml.corpus);
const rsaTsa = b64(rsaCorpus.objects[corpus.tsas.rsa.tsa].base64), rsaIssuer = b64(rsaCorpus.objects[corpus.tsas.rsa.issuer].base64);
const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const ml = {tsaDer: b64(mlCorpus.tsas[corpus.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies[corpus.tsas.ml.tsa]};
const ltInput = (base, defaults) => {
  const ca = b64(base.certificates.ca.base64);
  return {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: base.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint,
      compromiseMode: defaults.compromiseMode}};
};
const lt = load('raw-cades-lt.json'), pades = load(corpus.pades.basePdf.corpus), jades = load(corpus.jades.baseJws.corpus);
const run = {
  cades: item => assessCadesMtcSignature({signedDataDer: b64(corpus.cades.signedData[item].base64), documentDer: b64(lt.document.base64),
    certificateDer: b64(lt.certificates.target.base64), mtcPolicy: lt.mtcPolicy, timestamp: rsa,
    lt: ltInput(lt, load('raw-cades-lt-cases.json').defaults), archive: [rsa, ml]}),
  pades: item => assessPadesMtcSignature({pdfBytes: b64(corpus.pades.pdf[item].base64), certificateDer: b64(pades.certificates.target.base64),
    mtcPolicy: pades.mtcPolicy, timestamp: rsa, lt: ltInput(pades, load('raw-pades-cases.json').defaults), archive: [rsa, ml]}),
  jades: item => assessJadesMtcSignature({jwsJson: corpus.jades.jws[item].json, certificateDer: b64(jades.certificates.target.base64),
    mtcPolicy: jades.mtcPolicy, timestamp: rsa, lt: ltInput(jades, load('raw-jades-cases.json').defaults), archive: [rsa, ml]})
};
const label = s => s.tsaStatus + (s.coveredBy === undefined ? '' : '>' + s.coveredBy);

test('signature TSA status corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-signature-tsa-status-corpus-v1');
  assert.equal(vectors.format, 'original-signature-tsa-status-cases-v1');
  for (const item of [...Object.values(corpus.cades.signedData), ...Object.values(corpus.pades.pdf)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
  for (const item of Object.values(corpus.jades.jws)) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = run[vector.format](vector.item);
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.signatureStatus) assert.equal(label(result.timestamp), vector.signatureStatus);
  if (vector.expected.endsWith('_OVERLAP')) assert.equal(result.decision, 'INDETERMINATE');
});
