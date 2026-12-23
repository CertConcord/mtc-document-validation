import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessPadesMtcSignature} from './pades-mtc.mjs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';
import {assessRawErs} from './raw-ers.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-tsa-ocsp.json');
const vectors = load('raw-archive-tsa-ocsp-cases.json');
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
const cadesLt = load('raw-cades-lt.json'), pades = load(corpus.pades.basePdf.corpus), jades = load(corpus.jades.baseJws.corpus);
const label = s => s.tsaStatus + (s.coveredBy === undefined ? '' : '>' + s.coveredBy);
const cadesRun = (bytes, extra) => assessCadesMtcSignature({signedDataDer: bytes, documentDer: b64(cadesLt.document.base64),
  certificateDer: b64(cadesLt.certificates.target.base64), mtcPolicy: cadesLt.mtcPolicy, timestamp: rsa,
  lt: ltInput(cadesLt, load('raw-cades-lt-cases.json').defaults), ...extra});
const run = {
  cades: item => cadesRun(b64(corpus.cades.signedData[item].base64), {archive: [rsa, ml]}),
  ersCades: item => cadesRun(b64(corpus.ersCades.signedData[item].base64), {archive: rsa, evidence: rsa}),
  pades: item => assessPadesMtcSignature({pdfBytes: b64(corpus.pades.pdf[item].base64), certificateDer: b64(pades.certificates.target.base64),
    mtcPolicy: pades.mtcPolicy, timestamp: rsa, lt: ltInput(pades, load('raw-pades-cases.json').defaults), archive: [rsa, ml]}),
  jades: item => assessJadesMtcSignature({jwsJson: corpus.jades.jws[item].json, certificateDer: b64(jades.certificates.target.base64),
    mtcPolicy: jades.mtcPolicy, timestamp: rsa, lt: ltInput(jades, load('raw-jades-cases.json').defaults), archive: [rsa, ml]}),
  ers: item => assessRawErs({evidenceDer: b64(corpus.ers.records[item].base64), objectDer: b64(corpus.ers.object.base64),
    timestampEvidence: [[rsa], [ml]]})
};

test('archive TSA OCSP corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-archive-tsa-ocsp-corpus-v1');
  assert.equal(vectors.format, 'original-archive-tsa-ocsp-cases-v1');
  const items = [...Object.values(corpus.cades.signedData), ...Object.values(corpus.pades.pdf), ...Object.values(corpus.ers.records),
    ...Object.values(corpus.ersCades.signedData), corpus.ers.object];
  for (const item of items) { assert.equal(b64(item.base64).length, item.bytes); assert.equal(sha(b64(item.base64)), item.sha256); }
  for (const item of Object.values(corpus.jades.jws)) assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = run[vector.format](vector.item);
  assert.equal(result.reason ?? result.reasons?.[0] ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.tsaStatus) assert.deepEqual(result.archiveTimestamps.map(label), vector.tsaStatus);
  // Section 6.4: an indeterminate evidence-record status carries no existence time.
  if (vector.format === 'ersCades') {
    assert.equal(result.decision, 'INDETERMINATE');
    assert.ok(!Object.hasOwn(result, 'existenceAtMicros'));
  }
});
