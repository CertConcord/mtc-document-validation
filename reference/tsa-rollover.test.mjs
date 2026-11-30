import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-tsa-rollover.json');
const vectors = load('raw-tsa-rollover-cases.json');
const algorithms = load('raw-tsa-algorithms.json');
const delta = load('raw-delta-crl.json').tsa;
const timestampCa = load('raw-timestamp-der.json').objects['tsa-ca'];
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);

test('TSA rollover corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-tsa-rollover-der-v1');
  assert.equal(vectors.format, 'original-tsa-rollover-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
  assert.equal(corpus.objects.ca.sha256, algorithms.tsas.ecp256.issuer.sha256);
  assert.equal(corpus.objects['delta-base-old-key'].sha256, delta.crls.base.sha256);
});

// The TSA source of a case: the P-256 or RSA-SHA384 TSA of raw-tsa-algorithms.json, or the delta TSA of raw-delta-crl.json.
function source(vector) {
  if (vector.set === 'delta') {
    const issuerDer = b64(timestampCa.base64);
    return {responseDer: b64(delta.response.base64), requestDer: b64(delta.request.base64), coveredDer: b64(delta.covered.base64),
      tsaDer: b64(delta.certificate.base64), issuerDer, timestampPolicy: delta.policy, sourceId: delta.sourceId,
      observedAt: delta.observedAt, knownAt: delta.knownAt,
      scope: {scope: 'DIRECT_ISSUER_COMPLETE_CDP', crlDistributionPoint: delta.distributionPoint, deltaDistributionPoint: delta.deltaDistributionPoint}};
  }
  const tsaDer = b64(algorithms.tsas[vector.set].certificate.base64), issuerDer = b64(algorithms.tsas[vector.set].issuer.base64);
  const token = vector.set === 'rsa384' ? algorithms.retirementTokenRsa : algorithms.retirementToken;
  return {responseDer: b64(token.base64), coveredDer: b64(algorithms.covered.base64), tsaDer, issuerDer,
    timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: algorithms.policyOid, maxAccuracyMicros: 2000000,
      ...(vector.set === 'rsa384' ? {signatureDigest: 'sha384'} : {})},
    sourceId: 'tsa-rollover-source', observedAt: algorithms.genTime + 900, knownAt: algorithms.genTime + 1200,
    scope: {scope: vector.kind === 'ocsp' ? 'DIRECT_ISSUER_OCSP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP'}};
}

// Draft 93: the TSA retirement path reads a CRL or OCSP response of the issuer's new key after a rollover.
for (const vector of vectors.cases) test(vector.id, () => {
  const t = source(vector);
  const record = vector.corpusRecord ? b64(algorithms.records[vector.record].base64) : d(vector.record);
  const role = vector.kind === 'ocsp' ? 'ocspSigner' : 'crlSigner';
  const receipt = der => ({recordSha256: sha(der), sourceId: t.sourceId, observedAt: t.observedAt});
  const r = assessRawTsaRetirement({responseDer: t.responseDer, ...(t.requestDer ? {requestDer: t.requestDer} : {}),
    coveredDer: t.coveredDer, tsaDer: t.tsaDer, issuerDer: t.issuerDer, timestampPolicy: t.timestampPolicy,
    ...(vector.kind === 'ocsp' ? {ocspDer: record} : {crlDer: record}),
    ...(vector.delta ? {deltaCrlDer: d(vector.delta), admittedDeltaReceipt: receipt(d(vector.delta))} : {}),
    ...(vector.signer ? {[`${role}Der`]: d(vector.signer)} : {}),
    sourcePolicy: {issuerSha256: sha(t.issuerDer), sourceId: t.sourceId, ...t.scope,
      ...(vector.signer ? {[`${role}Sha256`]: corpus.objects[vector.admitted ?? vector.signer].sha256} : {})},
    admittedReceipt: receipt(record), knownAt: t.knownAt});
  assert.equal(r.reasons[0] ?? r.decision, vector.expected);
});
