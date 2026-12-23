import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {assessRawStatus, assessRawMtcStatus} from './raw-status.mjs';
import {assessRawTsaRetirement} from './raw-tsa-retirement.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const corpus = load('raw-critical-freshest.json');
const vectors = load('raw-critical-freshest-cases.json');
const mtc = load(corpus.corpora.mtc), tsa = load(corpus.corpora.tsa);
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const b64 = value => Buffer.from(value, 'base64');
const d = id => b64(corpus.objects[id].derBase64);
const sourceId = 'critical-freshest-source';
const unix = s => Math.floor(Date.parse(s) / 1000);
const receipt = (bytes, at) => ({recordSha256: sha(bytes), observedAt: at, sourceId});

test('critical freshestCRL corpus records exact bytes', () => {
  assert.equal(corpus.format, 'original-critical-freshest-der-v1');
  assert.equal(vectors.format, 'original-critical-freshest-cases-v1');
  for (const [id, item] of Object.entries(corpus.objects)) {
    assert.equal(d(id).length, item.bytes, id);
    assert.equal(sha(d(id)), item.sha256, id);
  }
});

// A status target whose freshestCRL is critical (X.509 (10/2019) section 9.6.2.6) gets no GOOD from an OCSP response or a
// base CRL without its delta; a delegated responder or TSA marking it critical stays refused by the critical-extension rule.
function run(item) {
  if (item.form === 'mtc') {
    const m = id => b64(mtc.objects[id].derBase64);
    return assessRawMtcStatus({kind: 'CRL', recordDer: d('mtc-crl-base'), targetDer: d('mtc-target-critical'), issuerDer: m('ca'),
      stateAt: unix('2026-06-05T12:00:00Z'), knownAt: unix('2026-06-06T00:00:00Z'), mtcPolicy: structuredClone(mtc.mtcPolicy),
      ...(item.negativeEvidence ? {negativeEvidence: true} : {}),
      policy: {issuerSha256: mtc.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only', crlDistributionPoint: mtc.distributionPoint},
      admittedReceipt: receipt(d('mtc-crl-base'), unix('2026-06-06T00:00:00Z'))});
  }
  if (item.form === 'tsa') {
    const tsaDer = d('tsa-critical'), issuerDer = d('tsa-issuer'), record = d(item.record);
    return assessRawTsaRetirement({responseDer: d('token-tsa-critical'), coveredDer: b64(tsa.covered.base64), tsaDer, issuerDer,
      ...(item.ocsp ? {ocspDer: record} : {crlDer: record}),
      timestampPolicy: {tsaSha256: sha(tsaDer), issuerSha256: sha(issuerDer), policyOid: tsa.policyOid, maxAccuracyMicros: 2000000},
      sourcePolicy: {issuerSha256: sha(issuerDer), sourceId, scope: item.ocsp ? 'DIRECT_ISSUER_OCSP' : 'DIRECT_ISSUER_COMPLETE_NO_CDP'},
      admittedReceipt: {recordSha256: sha(record), sourceId, observedAt: tsa.genTime + 900}, knownAt: tsa.genTime + 1200});
  }
  if (item.form === 'responder') {
    const record = d('ocsp-by-responder-critical');
    return assessRawStatus({kind: 'OCSP', recordDer: record, targetDer: d('target-non-critical'), issuerDer: d('ca'),
      responderDer: d('responder-critical'), responderCrlDer: d('crl-base'), stateAt: corpus.stateAt, knownAt: corpus.knownAt,
      policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
        responderCrlSha256: corpus.objects['crl-base'].sha256, responderCrlDistributionPoint: corpus.distributionPoint},
      admittedReceipt: receipt(record, corpus.knownAt)});
  }
  return assessRawStatus({kind: item.kind, recordDer: d(item.record), targetDer: d(item.target), issuerDer: d('ca'), stateAt: corpus.stateAt,
    knownAt: corpus.knownAt, ...(item.delta ? {deltaDer: d(item.delta), admittedDeltaReceipt: receipt(d(item.delta), corpus.knownAt)} : {}),
    policy: {issuerSha256: corpus.objects.ca.sha256, sourceId, compromiseMode: 'revocation-time-only',
      ...(item.kind === 'CRL' ? {crlDistributionPoint: corpus.distributionPoint} : {}),
      ...(item.delta ? {deltaDistributionPoint: corpus.deltaDistributionPoint} : {})},
    admittedReceipt: receipt(d(item.record), corpus.knownAt)});
}
for (const vector of vectors.cases) test(vector.id, () => {
  const result = run(vector);
  if (vector.reason === undefined) {
    assert.equal(result.status ?? result.decision, vector.expected);
    assert.deepEqual(result.reasons, []);
  } else {
    assert.equal(result.decision, vector.expected);
    assert.equal(result.reasons[0], vector.reason);
  }
});
