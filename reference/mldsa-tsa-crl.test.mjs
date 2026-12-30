import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {parseCrl} from './crl-der.mjs';
import {certificate} from './cert-der.mjs';
import expectations from './record-exits-expectations.json' with {type: 'json'};
const accepted = expectations['raw-mldsa-tsa-crl-cases.json'];

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-mldsa-tsa-crl.json');
const vectors = load('raw-mldsa-tsa-crl-cases.json');
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const rsaCorpus = load(corpus.tsas.rsa.corpus), mlCorpus = load(corpus.tsas.ml.corpus);
const rsaTsa = b64(rsaCorpus.objects[corpus.tsas.rsa.tsa].base64);
const rsaIssuer = b64(rsaCorpus.objects[corpus.tsas.rsa.issuer].base64);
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
const r = corpus.retirement;
const label = s => s.tsaStatus + (s.coveredBy === undefined ? '' : '>' + s.coveredBy);

test('ML-DSA TSA CRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-mldsa-tsa-crl-corpus-v1');
  assert.equal(vectors.format, 'original-mldsa-tsa-crl-cases-v1');
  for (const item of [...Object.values(corpus.cades.signedData), r.response, ...Object.values(r.crls)]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

test('without the TSA option an ML-DSA CRL is read and a section 4.1 ECDSA CRL is refused', () => {
  const observed = parseCrl({recordDer: b64(r.crls.cessation.base64), target: certificate(ml.tsaDer),
    issuer: certificate(ml.issuerDer), allowNoDistributionPoint: true});
  assert.deepEqual([observed.status, observed.thisUpdate, observed.nextUpdate, observed.revocationTime, observed.reason],
    ['REVOKED', 1796102000, 1796706800, 1796101000, 5]);
  const algorithms = load('raw-tsa-algorithms.json'), ecdsa = algorithms.tsas.ecp256;
  assert.throws(() => parseCrl({recordDer: b64(algorithms.records['p256-crl-cessation'].base64),
    target: certificate(b64(ecdsa.certificate.base64)), issuer: certificate(b64(ecdsa.issuer.base64)), allowNoDistributionPoint: true}),
  {code: 'CRL_SIGNATURE_ALGORITHM_UNSUPPORTED'});
});

for (const original of vectors.cases) {
  const vector = Object.hasOwn(accepted, original.id) ? {...original, expected: accepted[original.id], tsaStatus: ['NOT_REVOKED_IN_EVIDENCE', 'UNREAD_RECORD']} : original;
  test(vector.id, () => {
  if (vector.format === 'retirement') {
    const crlDer = b64(r.crls[vector.item].base64);
    const result = assessRawTsaRetirement({responseDer: b64(r.response.base64), coveredDer: b64(mlCorpus.covered.base64),
      tsaDer: ml.tsaDer, issuerDer: ml.issuerDer, crlDer, timestampPolicy: ml.policy,
      sourcePolicy: {issuerSha256: sha(ml.issuerDer), sourceId: r.sourceId, scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId: r.sourceId, observedAt: r.observedAt}, knownAt: r.knownAt});
    assert.equal(result.reasons[0] ?? result.decision, vector.expected);
    return;
  }
  const result = assessCadesMtcSignature({signedDataDer: b64(corpus.cades.signedData[vector.item].base64),
    documentDer: b64(cadesLt.document.base64), certificateDer: b64(cadesLt.certificates.target.base64),
    mtcPolicy: cadesLt.mtcPolicy, timestamp: rsa, lt, archive: [rsa, ml]});
  assert.equal(result.reason ?? result.decision, vector.expected);
  assert.ok(!Object.hasOwn(result, 'VALID'));
  if (vector.tsaStatus) assert.deepEqual(result.archiveTimestamps.map(label), vector.tsaStatus);
});

}
