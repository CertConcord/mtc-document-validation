import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-cades-delta-crl.json');
const vectors = load('raw-cades-delta-crl-cases.json');
const tsaCorpus = load(corpus.timestampPolicy.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = id => b64(tsaCorpus.objects[id].base64);
const tsa = der(corpus.timestampPolicy.tsa), tsaIssuer = der(corpus.timestampPolicy.issuer);
const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer),
  tsaSha256: sha(tsa), policyOid: corpus.timestampPolicy.policyOid,
  maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
const certificate = id => b64(corpus.certificates[id].base64);

test('CAdES delta CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-cades-delta-crl-corpus-v1');
  assert.equal(vectors.format, 'original-cades-delta-crl-cases-v1');
  for (const group of [corpus.signedData, corpus.certificates, corpus.records, {document: corpus.document}])
    for (const [id, item] of Object.entries(group)) {
      assert.equal(b64(item.base64).length, item.bytes, id);
      assert.equal(sha(b64(item.base64)), item.sha256, id);
    }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const d = vectors.defaults, ca = certificate('ca');
  const deltaPoint = vector.deltaPoint === undefined ? corpus.deltaDistributionPoint : vector.deltaPoint;
  const lt = {issuerDer: ca, evaluatedAt: d.evaluatedAt, mtcPolicy: corpus.mtcPolicy,
    statusPolicy: {issuerSha256: sha(ca), sourceId: d.sourceId, crlDistributionPoint: corpus.crlDistributionPoint,
      compromiseMode: d.compromiseMode, ...(deltaPoint === null ? {} : {deltaDistributionPoint: deltaPoint})}};
  const item = corpus.signedData[vector.signedData];
  const result = assessCadesMtcSignature({signedDataDer: b64(item.base64), documentDer: b64(corpus.document.base64),
    certificateDer: certificate('target'), mtcPolicy: corpus.mtcPolicy, timestamp, lt});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.signedDataSha256, item.sha256);
  if (vector.paired) {
    // The pair stands as one record: the base 66 with the delta 67 that names it (hex CRL numbers).
    const combined = result.longTerm.statusRecords.filter(r => r.deltaSha256);
    assert.equal(combined.length, vector.paired);
    assert.equal(combined[0].recordSha256, corpus.records['crl-base-66'].sha256);
    assert.equal(combined[0].deltaSha256, corpus.records['crl-delta-67-silent'].sha256);
    assert.deepEqual([combined[0].crlNumber, combined[0].deltaCrlNumber, combined[0].baseCrlNumber], ['42', '43', '42']);
  }
});
