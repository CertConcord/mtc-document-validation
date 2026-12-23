import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawTimestamp} from './raw-timestamp.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-declared-accuracy.json');
const vectors = load('raw-declared-accuracy-cases.json');
const t = load(corpus.timestampCorpus);
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const o = id => b64(t.objects[id].base64);
const policy = declared => ({tsaSha256: t.objects.tsa.sha256, issuerSha256: t.objects['tsa-ca'].sha256,
  policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000,
  ...(declared === undefined ? {} : {declaredAccuracyMicros: declared})});

test('declared accuracy corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-declared-accuracy-corpus-v1');
  assert.equal(vectors.format, 'original-declared-accuracy-cases-v1');
  for (const item of [corpus.crl, ...Object.values(corpus.signedData), corpus.lta.signedData, corpus.lta.thirdTsa, corpus.lta.thirdTsaIssuer]) {
    assert.equal(b64(item.base64).length, item.bytes);
    assert.equal(sha(b64(item.base64)), item.sha256);
  }
});

function run(vector) {
  if (vector.format === 'response') {
    const r = assessRawTimestamp({responseDer: o(vector.response), requestDer: o('request'), coveredDer: o('document'),
      tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: policy(vector.declared)});
    if (r.decision === 'SIGNED_CLAIM') {
      if (vector.upper) assert.equal(r.claimedUpperBoundMicros, vector.upper);
      if (vector.accuracy) assert.equal(r.accuracyMicros, vector.accuracy);
      assert.equal(r.accuracySource, vector.source);
    }
    return r.reasons[0] ?? r.decision;
  }
  if (vector.format === 'retirement') {
    // Section 4.3 copies declaredAccuracyMicros into its timestamp policy.
    const crlDer = b64(corpus.crl.base64);
    const r = assessRawTsaRetirement({responseDer: o('response-no-accuracy'), requestDer: o('request'), coveredDer: o('document'),
      tsaDer: o('tsa'), issuerDer: o('tsa-ca'), crlDer, timestampPolicy: policy(vector.declared),
      sourcePolicy: {issuerSha256: t.objects['tsa-ca'].sha256, sourceId: 'tsa-ca-crl', scope: 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(crlDer), sourceId: 'tsa-ca-crl', observedAt: corpus.noAccuracyGenTime + 200},
      knownAt: corpus.noAccuracyGenTime + 300});
    if (r.decision === 'BOUNDED_PRE_REVOCATION_CLAIM') assert.equal(r.accuracySource, 'policy');
    return r.reasons[0] ?? r.decision;
  }
  const status = load(corpus.statusCorpus), rel = load(status.relative.corpus), cert = status.certificates.ed25519;
  const relative = {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
    checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
    subtreeConsistencyProof: Buffer.alloc(0)};
  if (vector.format === 'lta') {
    // The archive chain: the declared accuracy of the third TSA decides whether it covers the
    // RSA TSA's compromise in time.
    const third = b64(corpus.lta.thirdTsa.base64), thirdIssuer = b64(corpus.lta.thirdTsaIssuer.base64);
    const rsa = {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: policy()};
    const issuerDer = b64(status.issuers.ca.base64);
    const r = assessCadesMtcSignature({signedDataDer: b64(corpus.lta.signedData.base64), documentDer: b64(status.document.base64),
      certificateDer: b64(cert.certificate.base64), relative, timestamp: rsa,
      lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer),
        sourceId: status.status.sourceId, crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode}},
      archive: [rsa, {tsaDer: third, issuerDer: thirdIssuer, policy: {tsaSha256: sha(third), issuerSha256: sha(thirdIssuer),
        policyOid: '1.3.6.1.4.1.55555.3161.1', maxAccuracyMicros: 2000000, declaredAccuracyMicros: vector.declared}}]});
    if (r.decision === 'CADES_LTA_BOUND_CLAIMS') assert.deepEqual(r.archiveTimestamps.map(x => x.accuracySource), ['token', 'policy']);
    return r.reason ?? r.decision;
  }
  const r = assessCadesMtcSignature({signedDataDer: b64(corpus.signedData[vector.item].base64),
    documentDer: b64(status.document.base64), certificateDer: b64(cert.certificate.base64),
    relative: {policy: structuredClone(status.policies.base), landmarkPublication: b64(rel.publication.base64),
      checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)})),
      subtreeConsistencyProof: Buffer.alloc(0)},
    timestamp: {tsaDer: o('tsa'), issuerDer: o('tsa-ca'), policy: policy(vector.declared)}});
  if (r.decision === 'CADES_BOUND_CLAIMS') {
    assert.equal(r.timestamp.accuracyMicros, vector.source ? vector.declared : 1000000);
    assert.equal(r.timestamp.accuracySource, vector.source ?? 'token');
  }
  return r.reason ?? r.decision;
}

for (const vector of vectors.cases) test(vector.id, () => {
  let code;
  try { code = run(vector); } catch (error) { if (!error.code) throw error; code = error.code; }
  assert.equal(code, vector.expected);
});
