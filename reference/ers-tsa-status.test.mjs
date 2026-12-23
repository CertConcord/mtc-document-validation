import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawErs} from './raw-ers.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-ers-tsa-status.json');
const vectors = load('raw-ers-tsa-status-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.timestampCorpora.rsa), mlCorpus = load(corpus.timestampCorpora.ml);
const rsaTsa = b64(rsaCorpus.objects.tsa.base64), rsaIssuer = b64(rsaCorpus.objects['tsa-ca'].base64);
const evidence = {
  rsa: {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
    policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}},
  ml: {tsaDer: b64(mlCorpus.tsas['ml-dsa-87'].base64), issuerDer: b64(mlCorpus.issuer.base64), policy: mlCorpus.policies['ml-dsa-87']}
};
const label = o => o.tsaStatus + (o.coveredBy === undefined ? '' : '>' + o.coveredBy);
const cadesLt = load('raw-cades-lt.json');
const ltDefaults = load('raw-cades-lt-cases.json').defaults;
const ca = b64(cadesLt.certificates.ca.base64);
const lt = {issuerDer: ca, evaluatedAt: ltDefaults.evaluatedAt, mtcPolicy: cadesLt.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: ltDefaults.sourceId, crlDistributionPoint: cadesLt.crlDistributionPoint,
    compromiseMode: ltDefaults.compromiseMode}};

test('evidence record TSA status corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-ers-tsa-status-corpus-v1');
  assert.equal(vectors.format, 'original-ers-tsa-status-cases-v1');
  for (const item of [corpus.object, ...Object.values(corpus.records), ...Object.values(corpus.cades.signedData)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'cades') {
    const result = assessCadesMtcSignature({signedDataDer: b64(corpus.cades.signedData[vector.item].base64),
      documentDer: b64(cadesLt.document.base64), certificateDer: b64(cadesLt.certificates.target.base64),
      mtcPolicy: cadesLt.mtcPolicy, timestamp: evidence.rsa, lt, archive: evidence.rsa, evidence: evidence.rsa});
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reason, vector.reason);
    return;
  }
  const result = assessRawErs({evidenceDer: b64(corpus.records[vector.record].base64), objectDer: b64(corpus.object.base64),
    timestampEvidence: vector.tsas.map(row => row.map(name => evidence[name]))});
  assert.equal(result.decision, vector.expected);
  assert.deepEqual(result.reasons, vector.reason ? [vector.reason] : []);
  if (vector.tsaStatus) assert.deepEqual(result.observations.map(label), vector.tsaStatus);
  if (vector.expected === 'INDETERMINATE') assert.equal(result.newestSupported, 0);
});
