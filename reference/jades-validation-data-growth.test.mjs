import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessJadesMtcSignature} from './jades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-jades-validation-data-growth.json');
const vectors = load('raw-jades-validation-data-growth-cases.json');
const base = load(corpus.baseJws.corpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.tsas.rsa.corpus), mlCorpus = load(corpus.tsas.ml.corpus);
const rsaTsa = b64(rsaCorpus.objects[corpus.tsas.rsa.tsa].base64);
const rsaIssuer = b64(rsaCorpus.objects[corpus.tsas.rsa.issuer].base64);
const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: base.timestampPolicy.policyOid, maxAccuracyMicros: base.timestampPolicy.maxAccuracyMicros}};
const ml = {tsaDer: b64(mlCorpus.tsas[corpus.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies[corpus.tsas.ml.tsa]};
const ca = b64(base.certificates.ca.base64);
const defaults = load('raw-jades-cases.json').defaults;
const lt = {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: base.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: base.crlDistributionPoint,
    compromiseMode: defaults.compromiseMode}};

test('JAdES validation data growth corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-jades-validation-data-growth-corpus-v1');
  assert.equal(vectors.format, 'original-jades-validation-data-growth-cases-v1');
  for (const [id, item] of Object.entries(corpus.jws)) {
    assert.equal(Buffer.byteLength(item.json), item.bytes, id);
    assert.equal(sha(Buffer.from(item.json, 'utf8')), item.sha256, id);
  }
});

for (const vector of vectors.cases) test(vector.id, () => {
  const result = assessJadesMtcSignature({jwsJson: corpus.jws[vector.item].json, certificateDer: b64(base.certificates.target.base64),
    mtcPolicy: base.mtcPolicy, timestamp: rsa, lt, archive: [rsa, ml]});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.unprotected !== undefined) {
    assert.deepEqual(result.archiveTimestamps.map(a => a.genTime), [corpus.archiveTimes.first, corpus.archiveTimes.second]);
    assert.deepEqual(result.unprotectedValidationData, {elements: vector.unprotected});
  }
});
