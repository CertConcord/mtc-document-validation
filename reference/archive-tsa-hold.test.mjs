import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {assessRawErs} from './raw-ers.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-archive-tsa-hold.json');
const vectors = load('raw-archive-tsa-hold-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.tsas.rsa.corpus), mlCorpus = load(corpus.tsas.ml.corpus);
const rsaTsa = b64(rsaCorpus.objects[corpus.tsas.rsa.tsa].base64), rsaIssuer = b64(rsaCorpus.objects[corpus.tsas.rsa.issuer].base64);
const rsa = {tsaDer: rsaTsa, issuerDer: rsaIssuer, policy: {issuerSha256: sha(rsaIssuer), tsaSha256: sha(rsaTsa),
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000}};
const ml = {tsaDer: b64(mlCorpus.tsas[corpus.tsas.ml.tsa].base64), issuerDer: b64(mlCorpus.issuer.base64),
  policy: mlCorpus.policies[corpus.tsas.ml.tsa]};
const cadesLt = load(corpus.cades.baseSignedData.corpus);
const defaults = load('raw-cades-lt-cases.json').defaults;
const ca = b64(cadesLt.certificates.ca.base64);
const lt = {issuerDer: ca, evaluatedAt: defaults.evaluatedAt, mtcPolicy: cadesLt.mtcPolicy,
  statusPolicy: {issuerSha256: sha(ca), sourceId: defaults.sourceId, crlDistributionPoint: cadesLt.crlDistributionPoint,
    compromiseMode: defaults.compromiseMode}};
const label = s => s.tsaStatus + (s.coveredBy === undefined ? '' : '>' + s.coveredBy);

test('archive TSA hold corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-archive-tsa-hold-corpus-v1');
  assert.equal(vectors.format, 'original-archive-tsa-hold-cases-v1');
  for (const item of [...Object.values(corpus.cades.signedData), corpus.retirement.crl, corpus.retirement.ocsp,
    corpus.ers.object, ...Object.values(corpus.ers.records)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

// Section 4.3: a hold of the retirement token's TSA (draft-69 candidate).
function retirement(vector) {
  const coherent = load('coherent-document-evidence.json');
  const t = load(corpus.retirement.tokenCorpus).tokens.rsa;
  const o = coherent.timestamp.objects;
  const record = b64(corpus.retirement[vector.item].base64);
  const ocsp = vector.item === 'ocsp';
  const result = assessRawTsaRetirement({responseDer: b64(o.response.derBase64), requestDer: b64(o.request.derBase64),
    coveredDer: b64(coherent.original_core.objects.signature.base64), tsaDer: b64(o.tsa.derBase64),
    issuerDer: b64(o.issuer.derBase64), ...(ocsp ? {ocspDer: record} : {crlDer: record}),
    timestampPolicy: coherent.timestamp.policy,
    sourcePolicy: {issuerSha256: coherent.timestamp.policy.issuerSha256, sourceId: t.sourceId,
      scope: ocsp ? 'DIRECT_ISSUER_OCSP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
    admittedReceipt: {recordSha256: sha(record), sourceId: t.sourceId, observedAt: t.observedAt}, knownAt: t.knownAt});
  return result.reasons[0] ?? result.decision;
}

for (const vector of vectors.cases) test(vector.id, () => {
  if (vector.format === 'retirement') return assert.equal(retirement(vector), vector.expected);
  if (vector.format === 'ers') {
    // Evidence-record timestamps share the section 6.3 TSA status rule.
    const result = assessRawErs({evidenceDer: b64(corpus.ers.records[vector.item].base64), objectDer: b64(corpus.ers.object.base64),
      timestampEvidence: [[rsa], [ml]]});
    assert.equal(result.decision, vector.expected);
    assert.deepEqual(result.reasons, vector.reason ? [vector.reason] : []);
    assert.deepEqual(result.observations.map(label), vector.tsaStatus);
    return;
  }
  const result = assessCadesMtcSignature({signedDataDer: b64(corpus.cades.signedData[vector.item].base64),
    documentDer: b64(cadesLt.document.base64), certificateDer: b64(cadesLt.certificates.target.base64),
    mtcPolicy: cadesLt.mtcPolicy, timestamp: rsa, lt, archive: [rsa, ml]});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.tsaStatus) assert.deepEqual(result.archiveTimestamps.map(label), vector.tsaStatus);
});
