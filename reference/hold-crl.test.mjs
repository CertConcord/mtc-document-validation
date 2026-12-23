import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus} from './raw-status.mjs';
import {assessCadesMtcSignature} from './cades-mtc.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-hold-crl.json');
const vectors = load('raw-hold-crl-cases.json');
const cades = load(vectors.cadesCorpus), later = load(vectors.laterCorpus);
const frozen = load(corpus.classicCorpus), defaults = load('raw-status-cases.json').defaults;
const b64 = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const obj = id => b64(frozen.objects[id].derBase64);

test('hold corpora record exact bytes', () => {
  assert.equal(corpus.format, 'original-hold-crl-corpus-v1');
  assert.equal(vectors.format, 'original-hold-crl-cases-v1');
  assert.equal(cades.format, 'original-cades-hold-corpus-v1');
  assert.equal(later.format, 'original-later-hold-corpus-v1');
  for (const group of [corpus.leaves, corpus.crls, cades.signedData, cades.certificates, cades.records, later.signedData])
    for (const [id, item] of Object.entries(group)) {
      assert.equal(b64(item.base64).length, item.bytes, id);
      assert.equal(sha(b64(item.base64)), item.sha256, id);
    }
});

function classic(vector) {
  const issuerDer = obj('ca'), recordDer = b64(corpus.crls[vector.base].base64);
  const deltaDer = vector.delta ? b64(corpus.crls[vector.delta].base64) : undefined;
  const receipt = der => ({recordSha256: sha(der), observedAt: corpus.observedAt, sourceId: defaults.sourceId});
  return assessRawStatus({kind: 'CRL', recordDer, targetDer: b64(corpus.leaves[vector.leaf].base64), issuerDer,
    stateAt: corpus.stateAt, knownAt: corpus.knownAt,
    policy: {issuerSha256: sha(issuerDer), sourceId: defaults.sourceId, crlDistributionPoint: corpus.distributionPoint,
      compromiseMode: defaults.compromiseMode, deltaDistributionPoint: corpus.deltaDistributionPoint},
    admittedReceipt: receipt(recordDer), ...(deltaDer ? {deltaDer, admittedDeltaReceipt: receipt(deltaDer)} : {})});
}

function signature(vector) {
  const d = vectors.cadesDefaults, tsaCorpus = load(cades.timestampPolicy.corpus);
  const tsa = b64(tsaCorpus.objects[cades.timestampPolicy.tsa].base64);
  const tsaIssuer = b64(tsaCorpus.objects[cades.timestampPolicy.issuer].base64);
  const ca = b64(cades.certificates.ca.base64);
  return assessCadesMtcSignature({signedDataDer: b64(cades.signedData[vector.signedData].base64),
    documentDer: b64(cades.document.base64), certificateDer: b64(cades.certificates.target.base64),
    mtcPolicy: cades.mtcPolicy, timestamp: {tsaDer: tsa, issuerDer: tsaIssuer, policy: {issuerSha256: sha(tsaIssuer),
      tsaSha256: sha(tsa), policyOid: cades.timestampPolicy.policyOid, maxAccuracyMicros: cades.timestampPolicy.maxAccuracyMicros}},
    lt: {issuerDer: ca, evaluatedAt: d.evaluatedAt, mtcPolicy: cades.mtcPolicy,
      statusPolicy: {issuerSha256: sha(ca), sourceId: d.sourceId, crlDistributionPoint: cades.crlDistributionPoint,
        deltaDistributionPoint: cades.deltaDistributionPoint, compromiseMode: d.compromiseMode}}});
}

// Section 6.2 conflict path: the relative signer of the later-record corpus at B-LTA (later-records.test.mjs).
function appended(vector) {
  const status = load(load(later.laterRecordsCorpus).statusCorpus), rel = load(status.relative.corpus);
  const tsa = load(status.timestampPolicy.corpus), cert = status.certificates.ed25519;
  const tsaDer = b64(tsa.objects.tsa.base64), tsaIssuer = b64(tsa.objects['tsa-ca'].base64), issuerDer = b64(status.issuers.ca.base64);
  const timestamp = {tsaDer, issuerDer: tsaIssuer, policy: {tsaSha256: sha(tsaDer), issuerSha256: sha(tsaIssuer),
    policyOid: status.timestampPolicy.policyOid, maxAccuracyMicros: status.timestampPolicy.maxAccuracyMicros}};
  return assessCadesMtcSignature({signedDataDer: b64(later.signedData[vector.item].base64), documentDer: b64(status.document.base64),
    certificateDer: b64(cert.certificate.base64), relative: {policy: structuredClone(status.policies.base),
      landmarkPublication: b64(rel.publication.base64), subtreeConsistencyProof: Buffer.alloc(0),
      checkpointSignatures: cert.checkpoints.map(c => ({idHex: c.idHex, message: b64(c.message), signature: b64(c.signature)}))},
    timestamp, archive: [timestamp], lt: {issuerDer, evaluatedAt: status.status.evaluatedAt, statusPolicy: {issuerSha256: sha(issuerDer),
      sourceId: status.status.sourceId, crlDistributionPoint: status.status.crlDistributionPoint, compromiseMode: status.status.compromiseMode}}});
}

for (const vector of vectors.cases) test(vector.id, () => {
  const r = vector.format === 'cades' ? signature(vector) : vector.format === 'later' ? appended(vector) : classic(vector);
  const outcome = vector.format === 'cades' || vector.format === 'later' ? r.reason ?? r.decision : r.reasons[0] ?? r.decision;
  assert.equal(outcome, vector.expected);
  if (vector.expected === 'CADES_LT_CERTIFICATE_ON_HOLD' || vector.expected === 'CRL_CERTIFICATE_ON_HOLD')
    assert.equal(r.decision, 'INDETERMINATE');
  if (vector.expected === 'CRL_CERTIFICATE_ON_HOLD') assert.equal(r.holdTime, r.revocationTime);
  if (vector.id === 'hold-crl-released-by-delta') {
    assert.equal(r.releasedHold.releasedBy, r.thisUpdate);
    assert.ok(r.releasedHold.holdTime <= r.releasedHold.releasedBy);
    assert.equal(r.revocationTime, null);
  }
});
