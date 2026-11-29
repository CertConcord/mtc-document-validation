import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawMtcIssuance} from './raw-mtc-issuance.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-cades-lt.json');
const vectors = load('raw-cades-lt-cases.json');
const tsaCorpus = load(corpus.timestampPolicy.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const der = id => b64(tsaCorpus.objects[id].base64);
const tsa = der(corpus.timestampPolicy.tsa), tsaIssuer = der(corpus.timestampPolicy.issuer);
const timestamp = {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer),
  tsaSha256: sha(tsa), policyOid: corpus.timestampPolicy.policyOid,
  maxAccuracyMicros: corpus.timestampPolicy.maxAccuracyMicros}};
const certificate = id => b64(corpus.certificates[id].base64);

test('original CAdES LT corpus is pinned and its MTC certificate proves issuance', () => {
  assert.equal(corpus.format, 'original-cades-lt-corpus-v1');
  assert.equal(vectors.format, 'original-cades-lt-cases-v1');
  for (const group of [corpus.signedData, corpus.certificates, corpus.records, {document: corpus.document}])
    for (const [id, item] of Object.entries(group)) {
      const bytes = b64(item.base64);
      assert.equal(bytes.length, item.bytes, id);
      assert.equal(sha(bytes), item.sha256, id);
    }
  assert.equal(assessRawMtcIssuance({certificateDer: certificate('target'),
    policy: corpus.mtcPolicy}).decision, 'ISSUANCE_PROVEN');
  const {genTime, lower, upper} = corpus.timestampBounds;
  assert.deepEqual([lower, upper], [genTime - 1, genTime + 1]);
});

for (const vector of vectors.cases) test(vector.id, () => {
  const d = vectors.defaults;
  const ca = certificate('ca');
  const lt = {issuerDer: ca, evaluatedAt: vector.evaluatedAt ?? d.evaluatedAt, mtcPolicy: corpus.mtcPolicy,
    statusPolicy: {issuerSha256: sha(vector.issuerSha256 ? certificate(vector.issuerSha256) : ca),
      sourceId: d.sourceId, crlDistributionPoint: corpus.crlDistributionPoint,
      compromiseMode: d.compromiseMode}};
  const item = corpus.signedData[vector.signedData];
  const result = assessCadesMtcSignature({signedDataDer: b64(item.base64),
    documentDer: b64(corpus.document.base64), certificateDer: certificate('target'),
    mtcPolicy: corpus.mtcPolicy, timestamp, ...(vector.withoutLt ? {} : {lt})});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.equal(result.signedDataSha256, item.sha256);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.expected === 'CADES_LT_BOUND_CLAIMS') {
    assert.equal(result.mtcRevision, corpus.mtcPolicy.mtcRevision);
    assert.equal(result.timestamp.genTime, corpus.timestampBounds.genTime);
    assert.equal(result.longTerm.stateAtMicros, String(corpus.timestampBounds.upper * 1000000));
    assert.ok(result.longTerm.statusRecords.length > 0);
    for (const record of result.longTerm.statusRecords)
      assert.ok(Object.values(corpus.records).some(r => r.sha256 === record.recordSha256));
  }
});
